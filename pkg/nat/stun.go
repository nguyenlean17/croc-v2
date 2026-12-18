package nat

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// RFC 5389 STUN constants.
const (
	stunBindingRequest  uint16 = 0x0001
	stunBindingResponse uint16 = 0x0101
	stunMagicCookie     uint32 = 0x2112A442

	attrMappedAddress    uint16 = 0x0001
	attrXorMappedAddress uint16 = 0x0020
)

// DefaultSTUNServers are public RFC 5389 STUN servers used when --stun is not set.
var DefaultSTUNServers = []string{
	"stun.l.google.com:19302",
	"stun.cloudflare.com:3478",
}

// DiscoverPublicAddr sends an RFC 5389 STUN Binding Request from the given
// already-bound *net.UDPConn so the discovered public ip:port matches the exact
// NAT mapping of that socket.
func DiscoverPublicAddr(ctx context.Context, conn *net.UDPConn, stunServers []string) (*net.UDPAddr, error) {
	if len(stunServers) == 0 {
		stunServers = DefaultSTUNServers
	}
	var lastErr error
	for _, srv := range stunServers {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		addr, err := stunQueryOnce(ctx, conn, srv)
		if err == nil {
			return addr, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("stun: no servers configured")
	}
	return nil, fmt.Errorf("stun discovery failed: %w", lastErr)
}

func stunQueryOnce(ctx context.Context, conn *net.UDPConn, server string) (*net.UDPAddr, error) {
	rAddr, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return nil, err
	}

	var txID [12]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return nil, err
	}

	var req [20]byte
	binary.BigEndian.PutUint16(req[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(req[2:4], 0) // message length = 0
	binary.BigEndian.PutUint32(req[4:8], stunMagicCookie)
	copy(req[8:20], txID[:])

	deadline := time.Now().Add(2 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	if _, err := conn.WriteToUDP(req[:], rAddr); err != nil {
		return nil, err
	}

	buf := make([]byte, 512)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return nil, err
		}
		mapped, err := parseSTUNResponse(buf[:n], txID)
		if err == nil {
			return mapped, nil
		}
	}
}

func parseSTUNResponse(pkt []byte, expectedTxID [12]byte) (*net.UDPAddr, error) {
	if len(pkt) < 20 {
		return nil, errors.New("stun: response too short")
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	cookie := binary.BigEndian.Uint32(pkt[4:8])
	if msgType != stunBindingResponse || cookie != stunMagicCookie {
		return nil, errors.New("stun: not a valid binding response")
	}
	if len(pkt) < 20+msgLen {
		return nil, errors.New("stun: truncated response")
	}
	for i := 0; i < 12; i++ {
		if pkt[8+i] != expectedTxID[i] {
			return nil, errors.New("stun: transaction id mismatch")
		}
	}

	var fallback *net.UDPAddr
	off := 20
	end := 20 + msgLen
	for off+4 <= end {
		attrType := binary.BigEndian.Uint16(pkt[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		off += 4
		if off+attrLen > end {
			break
		}
		val := pkt[off : off+attrLen]
		// STUN attributes are padded to 4-byte boundaries
		off += (attrLen + 3) &^ 3

		switch attrType {
		case attrXorMappedAddress:
			if addr, ok := decodeAddressAttr(val, true, expectedTxID); ok {
				return addr, nil
			}
		case attrMappedAddress:
			if addr, ok := decodeAddressAttr(val, false, expectedTxID); ok {
				fallback = addr
			}
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, errors.New("stun: no mapped address attribute found")
}

func decodeAddressAttr(val []byte, xor bool, txID [12]byte) (*net.UDPAddr, bool) {
	if len(val) < 8 {
		return nil, false
	}
	family := val[1]
	port := binary.BigEndian.Uint16(val[2:4])
	if xor {
		port ^= uint16(stunMagicCookie >> 16)
	}
	switch family {
	case 0x01: // IPv4
		if len(val) < 8 {
			return nil, false
		}
		ip := make(net.IP, 4)
		copy(ip, val[4:8])
		if xor {
			var cookieBytes [4]byte
			binary.BigEndian.PutUint32(cookieBytes[:], stunMagicCookie)
			for i := 0; i < 4; i++ {
				ip[i] ^= cookieBytes[i]
			}
		}
		return &net.UDPAddr{IP: ip, Port: int(port)}, true

	case 0x02: // IPv6
		if len(val) < 20 {
			return nil, false
		}
		ip := make(net.IP, 16)
		copy(ip, val[4:20])
		if xor {
			var mask [16]byte
			binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
			copy(mask[4:16], txID[:])
			for i := 0; i < 16; i++ {
				ip[i] ^= mask[i]
			}
		}
		return &net.UDPAddr{IP: ip, Port: int(port)}, true
	}
	return nil, false
}

// LocalSTUNServer is a lightweight RFC 5389 STUN server for self-hosting,
// offline testing, and local demos.
type LocalSTUNServer struct {
	conn   *net.UDPConn
	stopCh chan struct{}
}

// StartLocalSTUNServer binds a UDP STUN server on listenAddr (e.g. "127.0.0.1:0").
func StartLocalSTUNServer(listenAddr string) (*LocalSTUNServer, error) {
	uAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", uAddr)
	if err != nil {
		return nil, err
	}
	s := &LocalSTUNServer{conn: conn, stopCh: make(chan struct{})}
	go s.serve()
	return s, nil
}

// Addr returns the listening host:port of the STUN server.
func (s *LocalSTUNServer) Addr() string {
	return s.conn.LocalAddr().String()
}

// Close stops the STUN server.
func (s *LocalSTUNServer) Close() error {
	select {
	case <-s.stopCh:
	default:
		close(s.stopCh)
	}
	return s.conn.Close()
}

func (s *LocalSTUNServer) serve() {
	buf := make([]byte, 512)
	for {
		n, rAddr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 20 {
			continue
		}
		if binary.BigEndian.Uint16(buf[0:2]) != stunBindingRequest ||
			binary.BigEndian.Uint32(buf[4:8]) != stunMagicCookie {
			continue
		}
		resp := buildSTUNResponse(buf[8:20], rAddr)
		_, _ = s.conn.WriteToUDP(resp, rAddr)
	}
}

func buildSTUNResponse(txID []byte, rAddr *net.UDPAddr) []byte {
	var attr []byte
	if ip4 := rAddr.IP.To4(); ip4 != nil {
		attr = make([]byte, 12)
		binary.BigEndian.PutUint16(attr[0:2], attrXorMappedAddress)
		binary.BigEndian.PutUint16(attr[2:4], 8)
		attr[4] = 0
		attr[5] = 0x01
		binary.BigEndian.PutUint16(attr[6:8], uint16(rAddr.Port)^uint16(stunMagicCookie>>16))
		var cookieBytes [4]byte
		binary.BigEndian.PutUint32(cookieBytes[:], stunMagicCookie)
		for i := 0; i < 4; i++ {
			attr[8+i] = ip4[i] ^ cookieBytes[i]
		}
	} else {
		ip16 := rAddr.IP.To16()
		attr = make([]byte, 24)
		binary.BigEndian.PutUint16(attr[0:2], attrXorMappedAddress)
		binary.BigEndian.PutUint16(attr[2:4], 20)
		attr[4] = 0
		attr[5] = 0x02
		binary.BigEndian.PutUint16(attr[6:8], uint16(rAddr.Port)^uint16(stunMagicCookie>>16))
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
		copy(mask[4:16], txID[:12])
		for i := 0; i < 16; i++ {
			attr[8+i] = ip16[i] ^ mask[i]
		}
	}

	resp := make([]byte, 20+len(attr))
	binary.BigEndian.PutUint16(resp[0:2], stunBindingResponse)
	binary.BigEndian.PutUint16(resp[2:4], uint16(len(attr)))
	binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
	copy(resp[8:20], txID[:12])
	copy(resp[20:], attr)
	return resp
}
