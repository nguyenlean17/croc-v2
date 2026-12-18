package nat

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/nguyenlean17/croc-v2/pkg/crypto"
)

const (
	udpFragSize    = 1150 // MTU-safe payload per UDP datagram
	udpWindowSize  = 48
	udpDirData     = byte(21)
	udpDirAck      = byte(22)
	udpTypeData    = byte(0x41)
	udpTypeAck     = byte(0x42)
	udpTypeDone    = byte(0x43)
)

// SendDirectUDP transmits payload directly over a NAT-punched *net.UDPConn to
// peerAddr using AES-256-GCM per-datagram encryption and selective-ACK ARQ.
// Zero data bytes pass through any Relay.
func SendDirectUDP(ctx context.Context, conn *net.UDPConn, peerAddr *net.UDPAddr, cipher *crypto.AEADCipher, payload []byte) error {
	totalFrags := uint32(1)
	if len(payload) > 0 {
		totalFrags = uint32((len(payload) + udpFragSize - 1) / udpFragSize)
	}
	acked := make([]bool, totalFrags)
	sentAt := make([]time.Time, totalFrags)
	var ackedCount uint32

	sendFrag := func(idx uint32) error {
		off := int(idx) * udpFragSize
		end := off + udpFragSize
		if end > len(payload) {
			end = len(payload)
		}
		var hdr [8]byte
		binary.BigEndian.PutUint32(hdr[0:4], idx)
		binary.BigEndian.PutUint32(hdr[4:8], totalFrags)
		sealed := cipher.Seal(udpDirData, uint64(idx), hdr[:], payload[off:end])

		pkt := make([]byte, 1+8+len(sealed))
		pkt[0] = udpTypeData
		copy(pkt[1:9], hdr[:])
		copy(pkt[9:], sealed)
		sentAt[idx] = time.Now()
		_, err := conn.WriteToUDP(pkt, peerAddr)
		return err
	}

	var nextIdx uint32
	inFlight := 0
	buf := make([]byte, 2048)

	for ackedCount < totalFrags {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		for inFlight < udpWindowSize && nextIdx < totalFrags {
			if err := sendFrag(nextIdx); err != nil {
				return err
			}
			nextIdx++
			inFlight++
		}

		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		n, _, err := conn.ReadFromUDP(buf)
		if err == nil && n > 9 && buf[0] == udpTypeAck {
			seq := binary.BigEndian.Uint64(buf[1:9])
			pt, oerr := cipher.Open(udpDirAck, seq, []byte("uack"), buf[9:n])
			if oerr == nil && len(pt) >= 2 {
				cnt := int(binary.BigEndian.Uint16(pt[0:2]))
				if len(pt) == 2+4*cnt {
					for i := 0; i < cnt; i++ {
						idx := binary.BigEndian.Uint32(pt[2+4*i : 6+4*i])
						if idx < totalFrags && !acked[idx] {
							acked[idx] = true
							ackedCount++
							if inFlight > 0 {
								inFlight--
							}
						}
					}
				}
			}
		}

		// Retransmit any unacked in-flight fragment older than 60ms.
		now := time.Now()
		for i := uint32(0); i < nextIdx; i++ {
			if !acked[i] && now.Sub(sentAt[i]) > 60*time.Millisecond {
				_ = sendFrag(i)
			}
		}
	}

	// Send authenticated Done with SHA-256 so receiver knows transfer is complete.
	sum := sha256.Sum256(payload)
	sealedDone := cipher.Seal(udpDirData, uint64(totalFrags)+1, []byte("udone"), sum[:])
	donePkt := make([]byte, 1+8+len(sealedDone))
	donePkt[0] = udpTypeDone
	binary.BigEndian.PutUint64(donePkt[1:9], uint64(totalFrags)+1)
	copy(donePkt[9:], sealedDone)
	for i := 0; i < 3; i++ {
		_, _ = conn.WriteToUDP(donePkt, peerAddr)
		time.Sleep(10 * time.Millisecond)
	}
	_ = conn.SetReadDeadline(time.Time{})
	return nil
}

// ReceiveDirectUDP receives an encrypted payload directly over a NAT-punched
// *net.UDPConn, sends batched selective ACKs, and verifies SHA-256.
func ReceiveDirectUDP(ctx context.Context, conn *net.UDPConn, peerAddr *net.UDPAddr, cipher *crypto.AEADCipher) ([]byte, error) {
	var totalFrags uint32
	var frags [][]byte
	var gotCount uint32
	var ackSeq uint64 = 1
	pendingAcks := make([]uint32, 0, 16)

	flushAcks := func() {
		if len(pendingAcks) == 0 {
			return
		}
		pt := make([]byte, 2+4*len(pendingAcks))
		binary.BigEndian.PutUint16(pt[0:2], uint16(len(pendingAcks)))
		for i, idx := range pendingAcks {
			binary.BigEndian.PutUint32(pt[2+4*i:6+4*i], idx)
		}
		pendingAcks = pendingAcks[:0]

		seq := ackSeq
		ackSeq++
		sealed := cipher.Seal(udpDirAck, seq, []byte("uack"), pt)
		pkt := make([]byte, 1+8+len(sealed))
		pkt[0] = udpTypeAck
		binary.BigEndian.PutUint64(pkt[1:9], seq)
		copy(pkt[9:], sealed)
		_, _ = conn.WriteToUDP(pkt, peerAddr)
	}

	buf := make([]byte, 2048)
	var expectedHash [32]byte
	gotHash := false

	for {
		if ctx.Err() != nil {
			_ = conn.SetReadDeadline(time.Time{})
			return nil, ctx.Err()
		}
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			flushAcks()
			if totalFrags > 0 && gotCount == totalFrags && gotHash {
				break
			}
			continue
		}
		if n < 10 {
			continue
		}
		switch buf[0] {
		case udpTypeData:
			idx := binary.BigEndian.Uint32(buf[1:5])
			tot := binary.BigEndian.Uint32(buf[5:9])
			if tot == 0 || tot > 1_000_000 || idx >= tot {
				continue
			}
			pt, oerr := cipher.Open(udpDirData, uint64(idx), buf[1:9], buf[9:n])
			if oerr != nil {
				continue
			}
			if totalFrags == 0 {
				totalFrags = tot
				frags = make([][]byte, tot)
			}
			if frags[idx] == nil {
				frags[idx] = pt
				gotCount++
			}
			pendingAcks = append(pendingAcks, idx)
			if len(pendingAcks) >= 12 || gotCount == totalFrags {
				flushAcks()
			}
		case udpTypeDone:
			seq := binary.BigEndian.Uint64(buf[1:9])
			pt, oerr := cipher.Open(udpDirData, seq, []byte("udone"), buf[9:n])
			if oerr == nil && len(pt) == 32 {
				copy(expectedHash[:], pt)
				gotHash = true
				flushAcks()
				if totalFrags > 0 && gotCount == totalFrags {
					goto assemble
				}
			}
		}
	}

assemble:
	_ = conn.SetReadDeadline(time.Time{})
	if totalFrags == 0 || gotCount != totalFrags {
		return nil, errors.New("nat direct udp: incomplete transfer")
	}
	totalLen := 0
	for _, f := range frags {
		totalLen += len(f)
	}
	out := make([]byte, 0, totalLen)
	for _, f := range frags {
		out = append(out, f...)
	}
	gotSum := sha256.Sum256(out)
	if gotHash && gotSum != expectedHash {
		return nil, fmt.Errorf("nat direct udp: sha256 mismatch")
	}
	return out, nil
}
