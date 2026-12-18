package nat

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

const (
	punchMagic = "CRV2P" // 5 bytes
	punchSYN   = byte(0x01)
	punchACK   = byte(0x02)
	punchData  = byte(0x03)

	// UDP packet layout: [magic(5B) || type(1B) || peerID(8B) || mac(16B)] = 30 bytes
	punchPacketLen = 30
)

var (
	ErrPunchTimeout = errors.New("nat: udp hole punching timed out (likely symmetric NAT; falling back to relay)")
)

// DerivePunchKey derives a 32-byte authentication key for UDP hole punching
// from a session or group control key so unauthenticated scanners are ignored.
func DerivePunchKey(ctrlKey [32]byte) [32]byte {
	m := hmac.New(sha256.New, ctrlKey[:])
	m.Write([]byte("croc-v2:nat-udp-punch:v1"))
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

func makePunchPacket(pType byte, localPeerID uint64, punchKey [32]byte) [punchPacketLen]byte {
	var pkt [punchPacketLen]byte
	copy(pkt[0:5], punchMagic)
	pkt[5] = pType
	binary.BigEndian.PutUint64(pkt[6:14], localPeerID)
	m := hmac.New(sha256.New, punchKey[:])
	m.Write(pkt[0:14])
	copy(pkt[14:30], m.Sum(nil)[:16])
	return pkt
}

func verifyPunchPacket(pkt []byte, punchKey [32]byte) (pType byte, peerID uint64, ok bool) {
	if len(pkt) != punchPacketLen || string(pkt[0:5]) != punchMagic {
		return 0, 0, false
	}
	m := hmac.New(sha256.New, punchKey[:])
	m.Write(pkt[0:14])
	if !hmac.Equal(pkt[14:30], m.Sum(nil)[:16]) {
		return 0, 0, false
	}
	return pkt[5], binary.BigEndian.Uint64(pkt[6:14]), true
}

// HolePunch performs authenticated simultaneous UDP hole punching from conn to
// one or more remote candidate addresses (e.g. STUN public ip:port + LAN ip:port).
// Returns the first bidirectional-verified *net.UDPAddr, or ErrPunchTimeout.
func HolePunch(ctx context.Context, conn *net.UDPConn, localPeerID uint64, punchKey [32]byte, candidates []string, timeout time.Duration) (*net.UDPAddr, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	var targets []*net.UDPAddr
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if addr, err := net.ResolveUDPAddr("udp", c); err == nil {
			targets = append(targets, addr)
		}
	}
	if len(targets) == 0 {
		return nil, errors.New("nat: no valid UDP candidate addresses")
	}

	synPkt := makePunchPacket(punchSYN, localPeerID, punchKey)
	ackPkt := makePunchPacket(punchACK, localPeerID, punchKey)

	punchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Periodically blast SYN packets to all candidate addresses to open NAT pinholes.
	go func() {
		ticker := time.NewTicker(80 * time.Millisecond)
		defer ticker.Stop()
		for {
			for _, t := range targets {
				_, _ = conn.WriteToUDP(synPkt[:], t)
			}
			select {
			case <-punchCtx.Done():
				return
			case <-ticker.C:
			}
		}
	}()

	buf := make([]byte, 256)
	var peerAddr *net.UDPAddr
	gotAck := false
	sentAck := false

	for {
		if punchCtx.Err() != nil {
			_ = conn.SetReadDeadline(time.Time{})
			if peerAddr != nil && sentAck {
				return peerAddr, nil
			}
			return nil, ErrPunchTimeout
		}
		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		n, rAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			_ = conn.SetReadDeadline(time.Time{})
			return nil, err
		}
		pType, remotePeer, ok := verifyPunchPacket(buf[:n], punchKey)
		if !ok || remotePeer == localPeerID {
			continue
		}

		peerAddr = rAddr
		switch pType {
		case punchSYN:
			// Reply immediately with ACK (twice for UDP loss resilience)
			_, _ = conn.WriteToUDP(ackPkt[:], rAddr)
			_, _ = conn.WriteToUDP(ackPkt[:], rAddr)
			sentAck = true
		case punchACK:
			gotAck = true
			if !sentAck {
				_, _ = conn.WriteToUDP(ackPkt[:], rAddr)
				sentAck = true
			}
		}
		if gotAck && sentAck {
			_ = conn.SetReadDeadline(time.Time{})
			return peerAddr, nil
		}
	}
}

// LocalUDPCandidates returns non-loopback local IPv4 addresses + the socket's
// bound port so peers on the same LAN can punch directly without hairpinning.
func LocalUDPCandidates(port int) []string {
	var out []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifaces {
		if (ifc.Flags&net.FlagUp) == 0 || (ifc.Flags&net.FlagLoopback) != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if ip4 := ipNet.IP.To4(); ip4 != nil {
					out = append(out, fmt.Sprintf("%s:%d", ip4.String(), port))
				}
			}
		}
	}
	return out
}
