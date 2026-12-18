package swarm

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nguyenlean17/croc-v2/pkg/crypto"
)

// ChunkProvider serves local verified chunks to P2P peers.
type ChunkProvider interface {
	// GetChunk returns the plaintext bytes of chunkIdx if available locally.
	GetChunk(chunkIdx uint32) ([]byte, bool)
	// PickUnseededChunk (used by Sender) picks a chunk that the requester lacks
	// (according to haveBitmap) prioritizing chunks uploaded the fewest times.
	PickUnseededChunk(haveBitmap []byte) (uint32, []byte, bool)
}

// P2PServer serves encrypted chunks directly over TCP to authenticated group peers.
// All requests and responses are authenticated with GroupCtrlKey / GroupDataKey
// so unauthorized LAN/localhost scanners cannot read chunks.
type P2PServer struct {
	peerID       uint64
	ln           net.Listener
	ctrlCipher   *crypto.AEADCipher
	dataCipher   *crypto.AEADCipher
	provider     ChunkProvider
	seq          atomic.Uint64
	bytesServed  atomic.Int64
	chunksServed atomic.Int64
	closeOnce    sync.Once
	stopCh       chan struct{}
	wg           sync.WaitGroup
}

// StartP2PServer starts a direct TCP chunk server on listenAddr (e.g. "127.0.0.1:0" or ":0").
// peerID namespaces the upper 32 bits of AEAD response sequence numbers so no two
// peers sharing GroupDataKey can ever reuse a GCM nonce.
func StartP2PServer(peerID uint64, listenAddr string, ctrlCipher, dataCipher *crypto.AEADCipher, provider ChunkProvider) (*P2PServer, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("p2p listen %s: %w", listenAddr, err)
	}
	s := &P2PServer{
		peerID:     peerID,
		ln:         ln,
		ctrlCipher: ctrlCipher,
		dataCipher: dataCipher,
		provider:   provider,
		stopCh:     make(chan struct{}),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Addr returns the reachable TCP address (host:port) of this P2P server.
func (s *P2PServer) Addr() string {
	return s.ln.Addr().String()
}

// Stats returns (chunksServed, bytesServed) over direct P2P.
func (s *P2PServer) Stats() (int64, int64) {
	return s.chunksServed.Load(), s.bytesServed.Load()
}

// Close shuts down the P2P TCP listener cleanly.
func (s *P2PServer) Close() {
	s.closeOnce.Do(func() {
		close(s.stopCh)
		_ = s.ln.Close()
		s.wg.Wait()
	})
}

func (s *P2PServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			s.handleConn(c)
		}(conn)
	}
}

func (s *P2PServer) handleConn(conn net.Conn) {
	for {
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		msgType, body, err := readP2PFrame(conn)
		if err != nil {
			return
		}
		seq, sealed, err := decodeSeqBody(body)
		if err != nil {
			return
		}

		var chunkIdx uint32
		var chunkData []byte
		var found bool

		switch msgType {
		case P2PReqSpecific:
			pt, err := s.ctrlCipher.Open(DirP2PReq, seq, []byte("p2p-req"), sealed)
			if err != nil || len(pt) != 4 {
				return
			}
			chunkIdx = binary.BigEndian.Uint32(pt)
			chunkData, found = s.provider.GetChunk(chunkIdx)

		case P2PReqAnyNew:
			bitmap, err := s.ctrlCipher.Open(DirP2PReq, seq, []byte("p2p-any"), sealed)
			if err != nil {
				return
			}
			chunkIdx, chunkData, found = s.provider.PickUnseededChunk(bitmap)

		default:
			return
		}

		respPlain := make([]byte, 5+len(chunkData))
		if found {
			respPlain[0] = P2PStatusOK
			binary.BigEndian.PutUint32(respPlain[1:5], chunkIdx)
			copy(respPlain[5:], chunkData)
			s.chunksServed.Add(1)
			s.bytesServed.Add(int64(len(chunkData)))
		} else {
			respPlain[0] = P2PStatusNotFound
			binary.BigEndian.PutUint32(respPlain[1:5], chunkIdx)
		}

		rSeq := (s.peerID << 32) | (s.seq.Add(1) & 0xffffffff)
		respSealed := s.dataCipher.Seal(DirP2PResp, rSeq, []byte("p2p-resp"), respPlain)
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := writeP2PFrame(conn, P2PRespChunk, encodeSeqBody(rSeq, respSealed)); err != nil {
			return
		}
	}
}

// FetchChunkFromPeer fetches a specific chunkIdx from a peer's P2P TCP server.
func FetchChunkFromPeer(ctx context.Context, addr string, chunkIdx uint32, ctrlCipher, dataCipher *crypto.AEADCipher, seq uint64) ([]byte, error) {
	var d net.Dialer
	d.Timeout = 4 * time.Second
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	var reqPlain [4]byte
	binary.BigEndian.PutUint32(reqPlain[:], chunkIdx)
	reqSealed := ctrlCipher.Seal(DirP2PReq, seq, []byte("p2p-req"), reqPlain[:])

	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := writeP2PFrame(conn, P2PReqSpecific, encodeSeqBody(seq, reqSealed)); err != nil {
		return nil, err
	}
	rType, rBody, err := readP2PFrame(conn)
	if err != nil {
		return nil, err
	}
	if rType != P2PRespChunk {
		return nil, fmt.Errorf("p2p: unexpected response type 0x%x", rType)
	}
	rSeq, rSealed, err := decodeSeqBody(rBody)
	if err != nil {
		return nil, err
	}
	pt, err := dataCipher.Open(DirP2PResp, rSeq, []byte("p2p-resp"), rSealed)
	if err != nil || len(pt) < 5 {
		return nil, errors.New("p2p: response authentication failed")
	}
	if pt[0] != P2PStatusOK {
		return nil, errors.New("p2p: chunk not found on peer")
	}
	gotIdx := binary.BigEndian.Uint32(pt[1:5])
	if gotIdx != chunkIdx {
		return nil, fmt.Errorf("p2p: chunk index mismatch got=%d want=%d", gotIdx, chunkIdx)
	}
	return pt[5:], nil
}

// FetchAnyNewFromSender asks Sender for an unseeded chunk that this receiver lacks.
func FetchAnyNewFromSender(ctx context.Context, senderAddr string, haveBitmap []byte, ctrlCipher, dataCipher *crypto.AEADCipher, seq uint64) (uint32, []byte, error) {
	var d net.Dialer
	d.Timeout = 4 * time.Second
	conn, err := d.DialContext(ctx, "tcp", senderAddr)
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()

	reqSealed := ctrlCipher.Seal(DirP2PReq, seq, []byte("p2p-any"), haveBitmap)
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := writeP2PFrame(conn, P2PReqAnyNew, encodeSeqBody(seq, reqSealed)); err != nil {
		return 0, nil, err
	}
	rType, rBody, err := readP2PFrame(conn)
	if err != nil {
		return 0, nil, err
	}
	if rType != P2PRespChunk {
		return 0, nil, fmt.Errorf("p2p: unexpected response type 0x%x", rType)
	}
	rSeq, rSealed, err := decodeSeqBody(rBody)
	if err != nil {
		return 0, nil, err
	}
	pt, err := dataCipher.Open(DirP2PResp, rSeq, []byte("p2p-resp"), rSealed)
	if err != nil || len(pt) < 5 {
		return 0, nil, errors.New("p2p: response authentication failed")
	}
	if pt[0] != P2PStatusOK {
		return 0, nil, errors.New("p2p: no chunk available")
	}
	idx := binary.BigEndian.Uint32(pt[1:5])
	return idx, pt[5:], nil
}

func writeP2PFrame(w io.Writer, msgType byte, body []byte) error {
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(1+len(body)))
	hdr[4] = msgType
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(body) > 0 {
		_, err := w.Write(body)
		return err
	}
	return nil
}

func readP2PFrame(r io.Reader) (byte, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n < 1 || n > 4<<20 {
		return 0, nil, fmt.Errorf("p2p: invalid frame size %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}
