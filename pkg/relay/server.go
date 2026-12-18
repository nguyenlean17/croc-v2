package relay

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nguyenlean17/croc-v2/pkg/ws"
)

// Config tunes Relay server memory and room limits.
type Config struct {
	WSPath            string        // WebSocket endpoint path (default "/ws")
	MaxRooms          int           // Max concurrent rooms (default 2048)
	MaxPeersPerRoom   int           // Max peers per room in 1-to-N swarm mode (default 64)
	MaxPeerQueueMsgs  int           // Max queued messages per peer (default 256)
	MaxPeerQueueBytes int64         // Max queued bytes per peer (default 16 MiB)
	WriteTimeout      time.Duration // Per-frame write deadline (default 15s)
	RoomIdleTTL       time.Duration // Cleanup empty rooms after TTL (default 2m)
}

func (c *Config) normalize() {
	if c.WSPath == "" {
		c.WSPath = "/ws"
	}
	if !strings.HasPrefix(c.WSPath, "/") {
		c.WSPath = "/" + c.WSPath
	}
	if c.MaxRooms <= 0 {
		c.MaxRooms = 2048
	}
	if c.MaxPeersPerRoom <= 0 {
		c.MaxPeersPerRoom = 64
	}
	if c.MaxPeerQueueMsgs <= 0 {
		c.MaxPeerQueueMsgs = 256
	}
	if c.MaxPeerQueueBytes <= 0 {
		c.MaxPeerQueueBytes = 16 << 20
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = 15 * time.Second
	}
	if c.RoomIdleTTL <= 0 {
		c.RoomIdleTTL = 2 * time.Minute
	}
}

type peer struct {
	id          uint64
	peerID      uint64 // Non-zero in 1-to-N routed swarm mode; 0 in legacy 1-to-1 mode
	role        string // "sender" or "receiver"
	conn        *ws.Conn
	sendCh      chan []byte
	queuedBytes atomic.Int64
	closeOnce   sync.Once
	doneCh      chan struct{}
}

func (p *peer) close() {
	p.closeOnce.Do(func() {
		close(p.doneCh)
		_ = p.conn.Close()
	})
}

type room struct {
	mu      sync.Mutex
	sender  *peer
	recv    *peer
	backlog [][]byte // Bounded buffer for 1-to-1 handshake packets sent before peer joins

	// Multi-peer 1-to-N swarm routing table (keyed by peerID > 0)
	peers map[uint64]*peer
}

// Server is a lightweight, zero-knowledge WebSocket relay that supports both
// 1-to-1 pairing (legacy mode) and 1-to-N routed rooms (swarm mode via ?peer=<id>).
// Designed to sit behind a real NGINX or Caddy reverse proxy.
type Server struct {
	cfg       Config
	mu        sync.Mutex
	rooms     map[string]*room
	nextID    atomic.Uint64
	closed    atomic.Bool
	closeCh   chan struct{}
	closeOnce sync.Once
}

// NewServer constructs a Relay HTTP handler.
func NewServer(cfg Config) *Server {
	cfg.normalize()
	return &Server{
		cfg:     cfg,
		rooms:   make(map[string]*room),
		closeCh: make(chan struct{}),
	}
}

// Handler returns an http.Handler serving WSPath and /healthz.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc(s.cfg.WSPath, s.handleWS)
	return mux
}

// Close terminates all active relay connections.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.closeCh)
		s.mu.Lock()
		rooms := make([]*room, 0, len(s.rooms))
		for _, rm := range s.rooms {
			rooms = append(rooms, rm)
		}
		s.rooms = make(map[string]*room)
		s.mu.Unlock()

		for _, rm := range rooms {
			rm.mu.Lock()
			if rm.sender != nil {
				rm.sender.close()
			}
			if rm.recv != nil {
				rm.recv.close()
			}
			for _, p := range rm.peers {
				p.close()
			}
			rm.peers = nil
			rm.mu.Unlock()
		}
	})
	return nil
}

func validateRoomID(id string) bool {
	if len(id) < 4 || len(id) > 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	if s.closed.Load() {
		http.Error(w, "relay shutting down", http.StatusServiceUnavailable)
		return
	}
	roomID := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("room")))
	role := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("role")))
	if !validateRoomID(roomID) || (role != "sender" && role != "receiver") {
		http.Error(w, "invalid room or role", http.StatusBadRequest)
		return
	}

	var peerID uint64
	if rawPeer := strings.TrimSpace(r.URL.Query().Get("peer")); rawPeer != "" {
		parsed, err := strconv.ParseUint(rawPeer, 10, 64)
		if err != nil || parsed == 0 {
			http.Error(w, "invalid peer id", http.StatusBadRequest)
			return
		}
		peerID = parsed
	}

	conn, err := ws.Upgrade(w, r, ws.DefaultMaxMessageBytes)
	if err != nil {
		return
	}

	p := &peer{
		id:     s.nextID.Add(1),
		peerID: peerID,
		role:   role,
		conn:   conn,
		sendCh: make(chan []byte, s.cfg.MaxPeerQueueMsgs),
		doneCh: make(chan struct{}),
	}

	rm, err := s.attachPeer(roomID, p)
	if err != nil {
		_ = conn.Close()
		return
	}
	defer s.detachPeer(roomID, rm, p)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer p.close()
		for {
			select {
			case <-p.doneCh:
				return
			case <-s.closeCh:
				return
			case msg := <-p.sendCh:
				p.queuedBytes.Add(-int64(len(msg)))
				if err := p.conn.WriteBinaryDeadline(msg, s.cfg.WriteTimeout); err != nil {
					return
				}
			}
		}
	}()

	for {
		msg, err := p.conn.ReadBinary()
		if err != nil {
			break
		}
		if p.peerID > 0 {
			s.forwardRouted(rm, p, msg)
		} else {
			s.forward(rm, p, msg)
		}
	}

	p.close()
	wg.Wait()
}

func (s *Server) attachPeer(roomID string, p *peer) (*room, error) {
	s.mu.Lock()
	rm, ok := s.rooms[roomID]
	if !ok {
		if len(s.rooms) >= s.cfg.MaxRooms {
			s.mu.Unlock()
			return nil, fmt.Errorf("max rooms reached")
		}
		rm = &room{}
		s.rooms[roomID] = rm
	}
	s.mu.Unlock()

	rm.mu.Lock()
	var oldPeer *peer
	var pending [][]byte
	if p.peerID > 0 {
		if rm.peers == nil {
			rm.peers = make(map[uint64]*peer)
		}
		if _, exists := rm.peers[p.peerID]; !exists && len(rm.peers) >= s.cfg.MaxPeersPerRoom {
			rm.mu.Unlock()
			return nil, fmt.Errorf("room peer limit reached")
		}
		oldPeer = rm.peers[p.peerID]
		rm.peers[p.peerID] = p
	} else {
		if p.role == "sender" {
			oldPeer = rm.sender
			rm.sender = p
		} else {
			oldPeer = rm.recv
			rm.recv = p
			if len(rm.backlog) > 0 {
				pending = rm.backlog
				rm.backlog = nil
			}
		}
	}
	rm.mu.Unlock()

	if oldPeer != nil {
		oldPeer.close()
	}
	for _, msg := range pending {
		s.enqueue(p, msg)
	}
	return rm, nil
}

func (s *Server) detachPeer(roomID string, rm *room, p *peer) {
	rm.mu.Lock()
	if p.peerID > 0 {
		if cur, ok := rm.peers[p.peerID]; ok && cur == p {
			delete(rm.peers, p.peerID)
		}
	} else {
		if p.role == "sender" && rm.sender == p {
			rm.sender = nil
		}
		if p.role == "receiver" && rm.recv == p {
			rm.recv = nil
		}
	}
	empty := rm.sender == nil && rm.recv == nil && len(rm.peers) == 0
	rm.mu.Unlock()

	if empty {
		s.mu.Lock()
		if cur, ok := s.rooms[roomID]; ok && cur == rm {
			rm.mu.Lock()
			if rm.sender == nil && rm.recv == nil && len(rm.peers) == 0 {
				delete(s.rooms, roomID)
			}
			rm.mu.Unlock()
		}
		s.mu.Unlock()
	}
}

func (s *Server) forward(rm *room, from *peer, msg []byte) {
	rm.mu.Lock()
	var target *peer
	if from.role == "sender" {
		target = rm.recv
		if target == nil && len(rm.backlog) < 8 && len(msg) <= 8192 {
			rm.backlog = append(rm.backlog, msg)
		}
	} else {
		target = rm.sender
	}
	rm.mu.Unlock()

	if target != nil {
		s.enqueue(target, msg)
	}
}

// forwardRouted implements 1-to-N zero-knowledge room routing.
// Incoming wire format: [dstPeerID(8B) || payload].
// Outgoing wire format: [srcPeerID(8B) || payload] (srcPeerID is stamped by the
// relay from the connection's own identity to prevent spoofing).
// dstPeerID == 0 broadcasts to all other peers in the room.
func (s *Server) forwardRouted(rm *room, from *peer, msg []byte) {
	if len(msg) < 8 {
		return
	}
	dstPeerID := binary.BigEndian.Uint64(msg[:8])
	out := make([]byte, len(msg))
	binary.BigEndian.PutUint64(out[:8], from.peerID)
	copy(out[8:], msg[8:])

	rm.mu.Lock()
	if dstPeerID == 0 {
		targets := make([]*peer, 0, len(rm.peers))
		for pid, p := range rm.peers {
			if pid != from.peerID {
				targets = append(targets, p)
			}
		}
		rm.mu.Unlock()
		for _, t := range targets {
			s.enqueue(t, out)
		}
		return
	}
	target := rm.peers[dstPeerID]
	rm.mu.Unlock()
	if target != nil {
		s.enqueue(target, out)
	}
}

func (s *Server) enqueue(target *peer, msg []byte) {
	n := int64(len(msg))
	if target.queuedBytes.Load()+n > s.cfg.MaxPeerQueueBytes {
		return
	}
	target.queuedBytes.Add(n)
	select {
	case target.sendCh <- msg:
	case <-target.doneCh:
		target.queuedBytes.Add(-n)
	default:
		target.queuedBytes.Add(-n)
	}
}
