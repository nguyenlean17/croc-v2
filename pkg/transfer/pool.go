package transfer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/nguyenlean17/croc-v2/pkg/ws"
)

// IncomingMsg pairs a received binary frame with the relay index it arrived on.
type IncomingMsg struct {
	RelayIdx int
	Data     []byte
}

type relaySlot struct {
	mu          sync.Mutex
	idx         int
	url         string
	conn        *ws.Conn
	alive       bool
	missedPongs int
	ewmaRTT     time.Duration
	inFlight    int
	bytesAcked  int64
	lastAckAt   time.Time
	throughput  float64 // bytes/sec EWMA measured over real wall-clock intervals
}

// RelayPool manages parallel WebSocket connections to M >= 1 relays with real
// end-to-end RTT/throughput tracking and automatic failover.
type RelayPool struct {
	slots    []*relaySlot
	incoming chan IncomingMsg
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

// DialRelayPool connects concurrently to all relay URLs for (roomID, role).
// Succeeds as long as at least one relay connects.
func DialRelayPool(ctx context.Context, relayURLs []string, roomID, role string, tlsCfg *tls.Config) (*RelayPool, error) {
	if len(relayURLs) == 0 {
		return nil, errors.New("at least one relay URL is required")
	}

	pool := &RelayPool{
		slots:    make([]*relaySlot, len(relayURLs)),
		incoming: make(chan IncomingMsg, 512),
		stopCh:   make(chan struct{}),
	}

	var mu sync.Mutex
	var connected int
	var lastErr error
	var wg sync.WaitGroup

	for i, raw := range relayURLs {
		slot := &relaySlot{
			idx:     i,
			url:     raw,
			ewmaRTT: 50 * time.Millisecond,
		}
		pool.slots[i] = slot

		wg.Add(1)
		go func(s *relaySlot) {
			defer wg.Done()
			fullURL, err := buildRelayURL(s.url, roomID, role)
			if err != nil {
				mu.Lock()
				lastErr = err
				mu.Unlock()
				return
			}
			dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			conn, err := ws.Dial(dialCtx, fullURL, &ws.DialOptions{
				TLSConfig:   tlsCfg,
				DialTimeout: 8 * time.Second,
			})
			if err != nil {
				mu.Lock()
				lastErr = err
				mu.Unlock()
				return
			}
			s.mu.Lock()
			s.conn = conn
			s.alive = true
			s.lastAckAt = time.Now()
			s.mu.Unlock()

			mu.Lock()
			connected++
			mu.Unlock()

			pool.startReader(s, conn)
			pool.startHeartbeat(s, conn)
		}(slot)
	}
	wg.Wait()

	if connected == 0 {
		pool.Close()
		return nil, fmt.Errorf("failed to connect to any relay: %w", lastErr)
	}
	return pool, nil
}

func buildRelayURL(raw, roomID, role string) (string, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "ws://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/ws"
	}
	q := u.Query()
	q.Set("room", roomID)
	q.Set("role", role)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (p *RelayPool) startReader(s *relaySlot, conn *ws.Conn) {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		defer p.markDead(s, conn)

		onPong := func(payload []byte) {
			s.mu.Lock()
			s.missedPongs = 0
			if len(payload) == 8 {
				sentNs := int64(0)
				for i := 0; i < 8; i++ {
					sentNs = (sentNs << 8) | int64(payload[i])
				}
				rtt := time.Since(time.Unix(0, sentNs))
				if rtt > 0 && rtt < 10*time.Second {
					s.ewmaRTT = (s.ewmaRTT*3 + rtt) / 4
				}
			}
			s.mu.Unlock()
		}

		for {
			data, err := conn.ReadBinaryWithPong(onPong)
			if err != nil {
				return
			}
			select {
			case p.incoming <- IncomingMsg{RelayIdx: s.idx, Data: data}:
			case <-p.stopCh:
				return
			}
		}
	}()
}

func (p *RelayPool) startHeartbeat(s *relaySlot, conn *ws.Conn) {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-p.stopCh:
				return
			case <-conn.Closed():
				return
			case <-ticker.C:
				s.mu.Lock()
				if !s.alive || s.conn != conn {
					s.mu.Unlock()
					return
				}
				s.missedPongs++
				missed := s.missedPongs
				s.mu.Unlock()

				// Require 3 consecutive missed pongs (~6s) before declaring silent blackhole.
				if missed > 3 {
					p.markDead(s, conn)
					return
				}
				nowNs := time.Now().UnixNano()
				var ts [8]byte
				for i := 7; i >= 0; i-- {
					ts[i] = byte(nowNs)
					nowNs >>= 8
				}
				if err := conn.WritePing(ts[:], 2*time.Second); err != nil {
					p.markDead(s, conn)
					return
				}
			}
		}
	}()
}

func (p *RelayPool) markDead(s *relaySlot, conn *ws.Conn) {
	s.mu.Lock()
	if s.conn == conn {
		s.alive = false
	}
	s.mu.Unlock()
	_ = conn.Close()
}

// Incoming returns the unified receive channel across all relays.
func (p *RelayPool) Incoming() <-chan IncomingMsg {
	return p.incoming
}

// Count returns total configured relays.
func (p *RelayPool) Count() int {
	return len(p.slots)
}

// AliveCount returns how many relays are currently healthy.
func (p *RelayPool) AliveCount() int {
	n := 0
	for _, s := range p.slots {
		s.mu.Lock()
		if s.alive {
			n++
		}
		s.mu.Unlock()
	}
	return n
}

// IsAlive reports whether relay idx is currently healthy.
func (p *RelayPool) IsAlive(idx int) bool {
	if idx < 0 || idx >= len(p.slots) {
		return false
	}
	s := p.slots[idx]
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.alive
}

// MinRTT returns the lowest EWMA RTT among healthy relays.
func (p *RelayPool) MinRTT() time.Duration {
	best := 100 * time.Millisecond
	found := false
	for _, s := range p.slots {
		s.mu.Lock()
		if s.alive && (!found || s.ewmaRTT < best) {
			best = s.ewmaRTT
			found = true
		}
		s.mu.Unlock()
	}
	return best
}

// PickRelay selects the best healthy relay using E2E RTT & in-flight load,
// optionally avoiding excludeIdx (used for tail-latency hedging).
func (p *RelayPool) PickRelay(excludeIdx int) (int, error) {
	bestIdx := -1
	bestScore := 0.0

	pick := func(skip int) int {
		bIdx := -1
		bScore := 0.0
		for _, s := range p.slots {
			if s.idx == skip {
				continue
			}
			s.mu.Lock()
			if !s.alive {
				s.mu.Unlock()
				continue
			}
			rttMs := float64(s.ewmaRTT.Microseconds()) / 1000.0
			if rttMs < 1.0 {
				rttMs = 1.0
			}
			// Higher score = lower latency and fewer chunks currently in flight.
			weight := 1000.0 / rttMs
			if s.throughput > 0 {
				weight *= (1.0 + s.throughput/(5<<20))
			}
			score := weight / float64(s.inFlight+1)
			s.mu.Unlock()

			if bIdx == -1 || score > bScore {
				bIdx = s.idx
				bScore = score
			}
		}
		return bIdx
	}

	bestIdx = pick(excludeIdx)
	if bestIdx == -1 && excludeIdx >= 0 {
		// Fall back to any alive relay if the excluded one is the sole survivor.
		bestIdx = pick(-1)
	}
	if bestIdx == -1 {
		return -1, errors.New("no healthy relays available")
	}
	_ = bestScore
	return bestIdx, nil
}

// Send writes a binary message to a specific relay with a bounded deadline.
func (p *RelayPool) Send(idx int, data []byte, timeout time.Duration) error {
	if idx < 0 || idx >= len(p.slots) {
		return fmt.Errorf("invalid relay index %d", idx)
	}
	s := p.slots[idx]
	s.mu.Lock()
	conn := s.conn
	alive := s.alive
	s.mu.Unlock()
	if !alive || conn == nil {
		return fmt.Errorf("relay %d is offline", idx)
	}
	if err := conn.WriteBinaryDeadline(data, timeout); err != nil {
		p.markDead(s, conn)
		return err
	}
	return nil
}

// Broadcast sends a control/handshake message to every healthy relay.
func (p *RelayPool) Broadcast(data []byte, timeout time.Duration) error {
	sent := 0
	var lastErr error
	for i := range p.slots {
		if !p.IsAlive(i) {
			continue
		}
		if err := p.Send(i, data, timeout); err != nil {
			lastErr = err
			continue
		}
		sent++
	}
	if sent == 0 {
		if lastErr != nil {
			return lastErr
		}
		return errors.New("no healthy relays to broadcast")
	}
	return nil
}

// AdjustInFlight updates the in-flight chunk counter for relay idx.
func (p *RelayPool) AdjustInFlight(idx, delta int) {
	if idx < 0 || idx >= len(p.slots) {
		return
	}
	s := p.slots[idx]
	s.mu.Lock()
	s.inFlight += delta
	if s.inFlight < 0 {
		s.inFlight = 0
	}
	s.mu.Unlock()
}

// RecordAck updates real end-to-end RTT and wall-clock throughput for relay idx.
func (p *RelayPool) RecordAck(idx int, chunkBytes int64, rtt time.Duration) {
	if idx < 0 || idx >= len(p.slots) {
		return
	}
	s := p.slots[idx]
	now := time.Now()
	s.mu.Lock()
	if rtt > 0 && rtt < 15*time.Second {
		s.ewmaRTT = (s.ewmaRTT*3 + rtt) / 4
	}
	s.bytesAcked += chunkBytes
	dt := now.Sub(s.lastAckAt).Seconds()
	if dt >= 0.05 {
		inst := float64(s.bytesAcked) / dt
		if s.throughput == 0 {
			s.throughput = inst
		} else {
			s.throughput = 0.7*s.throughput + 0.3*inst
		}
		s.bytesAcked = 0
		s.lastAckAt = now
	}
	s.mu.Unlock()
}

// Close shuts down all relay connections cleanly.
func (p *RelayPool) Close() {
	p.stopOnce.Do(func() {
		close(p.stopCh)
		for _, s := range p.slots {
			s.mu.Lock()
			c := s.conn
			s.alive = false
			s.mu.Unlock()
			if c != nil {
				_ = c.Close()
			}
		}
		p.wg.Wait()
	})
}
