package ws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	opBinary = 0x2
	opClose  = 0x8
	opPing   = 0x9
	opPong   = 0xA

	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	DefaultMaxMessageBytes = 4 << 20 // 4 MiB hard cap per frame
)

// Conn is a thread-safe RFC 6455 WebSocket binary connection.
// All writes are serialized under writeMu so concurrent senders/heartbeats
// can never interleave bytes on the underlying TCP/TLS stream.
type Conn struct {
	raw        net.Conn
	br         *bufio.Reader
	isClient   bool
	maxMsgSize int64

	readMu  sync.Mutex
	writeMu sync.Mutex

	closeOnce sync.Once
	closedCh  chan struct{}
}

// DialOptions configures a WebSocket client connection.
type DialOptions struct {
	TLSConfig   *tls.Config
	Headers     http.Header
	DialTimeout time.Duration
	MaxMsgSize  int64
}

// Dial opens a ws:// or wss:// WebSocket connection (works directly or through
// real NGINX/Caddy/Cloudflare reverse proxies).
func Dial(ctx context.Context, rawURL string, opts *DialOptions) (*Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("ws dial parse url: %w", err)
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return nil, fmt.Errorf("ws dial unsupported scheme %q", u.Scheme)
	}

	host := u.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		if u.Scheme == "wss" {
			host = net.JoinHostPort(host, "443")
		} else {
			host = net.JoinHostPort(host, "80")
		}
	}

	timeout := 10 * time.Second
	if opts != nil && opts.DialTimeout > 0 {
		timeout = opts.DialTimeout
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}

	var conn net.Conn
	if u.Scheme == "wss" {
		var tlsCfg *tls.Config
		if opts != nil && opts.TLSConfig != nil {
			tlsCfg = opts.TLSConfig.Clone()
		} else {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS13}
		}
		if tlsCfg.ServerName == "" {
			h, _, _ := net.SplitHostPort(host)
			tlsCfg.ServerName = h
		}
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", host)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, fmt.Errorf("ws dial tcp %s: %w", host, err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	var keyRaw [16]byte
	if _, err := rand.Read(keyRaw[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyRaw[:])

	reqPath := u.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\n", reqPath)
	fmt.Fprintf(&sb, "Host: %s\r\n", u.Host)
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&sb, "Sec-WebSocket-Key: %s\r\n", wsKey)
	sb.WriteString("Sec-WebSocket-Version: 13\r\n")
	if opts != nil {
		for k, vals := range opts.Headers {
			for _, v := range vals {
				if strings.ContainsAny(k+v, "\r\n") {
					_ = conn.Close()
					return nil, errors.New("ws dial: invalid CRLF in header")
				}
				fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
			}
		}
	}
	sb.WriteString("\r\n")

	if _, err := io.WriteString(conn, sb.String()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ws handshake write: %w", err)
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ws handshake read: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("ws handshake rejected: HTTP %d", resp.StatusCode)
	}
	expectedAccept := computeAccept(wsKey)
	if resp.Header.Get("Sec-WebSocket-Accept") != expectedAccept {
		_ = conn.Close()
		return nil, errors.New("ws handshake invalid Sec-WebSocket-Accept")
	}

	_ = conn.SetDeadline(time.Time{})

	maxMsg := int64(DefaultMaxMessageBytes)
	if opts != nil && opts.MaxMsgSize > 0 {
		maxMsg = opts.MaxMsgSize
	}
	return &Conn{
		raw:        conn,
		br:         br,
		isClient:   true,
		maxMsgSize: maxMsg,
		closedCh:   make(chan struct{}),
	}, nil
}

// Upgrade upgrades an incoming HTTP/1.1 request to an RFC 6455 WebSocket connection.
func Upgrade(w http.ResponseWriter, r *http.Request, maxMsgSize int64) (*Conn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!headerContainsToken(r.Header.Get("Connection"), "upgrade") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" {
		http.Error(w, "websocket upgrade required", http.StatusUpgradeRequired)
		return nil, errors.New("ws upgrade: missing websocket headers")
	}
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if wsKey == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("ws upgrade: missing Sec-WebSocket-Key")
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return nil, errors.New("ws upgrade: http.Hijacker unsupported")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, fmt.Errorf("ws hijack: %w", err)
	}

	accept := computeAccept(wsKey)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := io.WriteString(conn, resp); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ws write 101: %w", err)
	}

	if maxMsgSize <= 0 {
		maxMsgSize = DefaultMaxMessageBytes
	}
	return &Conn{
		raw:        conn,
		br:         rw.Reader,
		isClient:   false,
		maxMsgSize: maxMsgSize,
		closedCh:   make(chan struct{}),
	}, nil
}

func computeAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key)
	_, _ = io.WriteString(h, wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// WriteBinary writes a single RFC 6455 binary frame atomically.
func (c *Conn) WriteBinary(payload []byte) error {
	return c.writeFrame(opBinary, payload, 0)
}

// WriteBinaryDeadline writes a binary frame with a per-write deadline.
func (c *Conn) WriteBinaryDeadline(payload []byte, timeout time.Duration) error {
	return c.writeFrame(opBinary, payload, timeout)
}

// WritePing sends a WebSocket Ping control frame.
func (c *Conn) WritePing(payload []byte, timeout time.Duration) error {
	if len(payload) > 125 {
		payload = payload[:125]
	}
	return c.writeFrame(opPing, payload, timeout)
}

func (c *Conn) writeFrame(opcode byte, payload []byte, timeout time.Duration) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if timeout > 0 {
		_ = c.raw.SetWriteDeadline(time.Now().Add(timeout))
		defer func() { _ = c.raw.SetWriteDeadline(time.Time{}) }()
	}

	n := len(payload)
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|opcode) // FIN=1

	var maskBit byte
	if c.isClient {
		maskBit = 0x80
	}
	switch {
	case n <= 125:
		hdr = append(hdr, maskBit|byte(n))
	case n <= 65535:
		hdr = append(hdr, maskBit|126)
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(n))
	default:
		hdr = append(hdr, maskBit|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}

	var maskKey [4]byte
	if c.isClient {
		if _, err := rand.Read(maskKey[:]); err != nil {
			return err
		}
		hdr = append(hdr, maskKey[:]...)
	}

	if _, err := c.raw.Write(hdr); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	if c.isClient {
		masked := make([]byte, n)
		for i := 0; i < n; i++ {
			masked[i] = payload[i] ^ maskKey[i&3]
		}
		_, err := c.raw.Write(masked)
		return err
	}
	_, err := c.raw.Write(payload)
	return err
}

// ReadBinary reads the next binary message, automatically replying to Pings and
// ignoring Pongs. Returns io.EOF on clean close.
func (c *Conn) ReadBinary() ([]byte, error) {
	return c.ReadBinaryWithPong(nil)
}

// ReadBinaryWithPong reads the next binary message and invokes onPong when a
// WebSocket Pong control frame arrives.
func (c *Conn) ReadBinaryWithPong(onPong func([]byte)) ([]byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	var assembled []byte
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return nil, err
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		length := int64(hdr[1] & 0x7F)

		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return nil, err
			}
			length = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return nil, err
			}
			length = int64(binary.BigEndian.Uint64(ext[:]))
		}

		if length < 0 || length > c.maxMsgSize || int64(len(assembled))+length > c.maxMsgSize {
			_ = c.Close()
			return nil, fmt.Errorf("ws: frame exceeds max message size (%d)", c.maxMsgSize)
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
				return nil, err
			}
		}

		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return nil, err
			}
			if masked {
				for i := range payload {
					payload[i] ^= maskKey[i&3]
				}
			}
		}

		switch opcode {
		case opPing:
			_ = c.writeFrame(opPong, payload, 2*time.Second)
			continue
		case opPong:
			if onPong != nil {
				onPong(payload)
			}
			continue
		case opClose:
			_ = c.writeFrame(opClose, nil, 500*time.Millisecond)
			_ = c.Close()
			return nil, io.EOF
		case opBinary, 0x0: // binary or continuation
			if assembled == nil && fin {
				return payload, nil
			}
			assembled = append(assembled, payload...)
			if fin {
				return assembled, nil
			}
		default:
			_ = c.Close()
			return nil, fmt.Errorf("ws: unsupported opcode 0x%x", opcode)
		}
	}
}

// SetReadDeadline sets the read deadline on the underlying net.Conn.
func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.raw.SetReadDeadline(t)
}

// Closed returns a channel that is closed when Close() is called.
func (c *Conn) Closed() <-chan struct{} {
	return c.closedCh
}

// Close closes the underlying connection.
func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closedCh)
		err = c.raw.Close()
	})
	return err
}
