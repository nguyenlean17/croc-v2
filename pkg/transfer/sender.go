package transfer

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/nguyenlean17/croc-v2/pkg/crypto"
)

// SendOptions configures a multi-relay file send operation.
type SendOptions struct {
	FilePath    string
	RelayURLs   []string
	Code        crypto.TransferCode
	EnablePQ    bool
	PSK         []byte
	ChunkSize   int
	WindowSize  int
	HedgeAfter  time.Duration // Re-dispatch stuck chunks on another relay after this duration
	IdleTimeout time.Duration
	TLSConfig   *tls.Config
	OnProgress  func(acked, total uint32, activeRelays int)
}

// SendResult summarizes a completed send.
type SendResult struct {
	FileName     string
	FileSize     int64
	FileSHA256   string
	TotalChunks  uint32
	ChunksSent   uint32
	HedgedChunks uint32
	SkippedResume uint32
	Elapsed      time.Duration
	PQEnabled    bool
}

type inflightChunk struct {
	relayIdx int
	sentAt   time.Time
	hedged   bool
	size     int64
}

// Send streams a file end-to-end across multiple relays with E2EE, automatic
// mid-transfer failover, tail-latency hedging, and resume support.
func Send(ctx context.Context, opts SendOptions) (SendResult, error) {
	t0 := time.Now()
	if opts.ChunkSize <= 0 {
		opts.ChunkSize = DefaultChunkSize
	}
	if opts.WindowSize <= 0 {
		opts.WindowSize = DefaultWindowSize
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 60 * time.Second
	}

	f, err := os.Open(opts.FilePath)
	if err != nil {
		return SendResult{}, fmt.Errorf("open file: %w", err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return SendResult{}, err
	}
	if st.IsDir() {
		return SendResult{}, errors.New("sending directories is not supported; zip it first")
	}

	fileHash, err := hashFileSHA256(f)
	if err != nil {
		return SendResult{}, fmt.Errorf("hash file: %w", err)
	}
	fileHashHex := hex.EncodeToString(fileHash[:])

	var totalChunks uint32
	if st.Size() > 0 {
		totalChunks = uint32((st.Size() + int64(opts.ChunkSize) - 1) / int64(opts.ChunkSize))
	}

	meta := FileMeta{
		FileName:    filepath.Base(opts.FilePath),
		FileSize:    st.Size(),
		ChunkSize:   opts.ChunkSize,
		TotalChunks: totalChunks,
		FileSHA256:  fileHashHex,
	}

	pool, err := DialRelayPool(ctx, opts.RelayURLs, opts.Code.RoomID, "sender", opts.TLSConfig)
	if err != nil {
		return SendResult{}, err
	}
	defer pool.Close()

	// 1. SPAKE2 (+ optional ML-KEM-768) Handshake
	sh, pA, err := crypto.NewSenderHandshake(crypto.HandshakeConfig{
		RoomID:     opts.Code.RoomID,
		Passphrase: opts.Code.Passphrase,
		OptionalPQ: opts.EnablePQ,
		PSK:        opts.PSK,
	})
	if err != nil {
		return SendResult{}, fmt.Errorf("init handshake: %w", err)
	}
	helloFrame := encodeFrame(MsgHello, pA)
	if err := pool.Broadcast(helloFrame, 5*time.Second); err != nil {
		return SendResult{}, fmt.Errorf("send hello: %w", err)
	}

	// Re-broadcast Hello every 1.5s until Receiver joins and replies with MsgReady.
	helloTicker := time.NewTicker(1500 * time.Millisecond)
	defer helloTicker.Stop()

	idleTimer := time.NewTimer(opts.IdleTimeout)
	defer idleTimer.Stop()
	resetIdle := func() {
		if !idleTimer.Stop() {
			select {
			case <-idleTimer.C:
			default:
			}
		}
		idleTimer.Reset(opts.IdleTimeout)
	}

	var keys crypto.SessionKeys
	var acceptFrame []byte
	for {
		select {
		case <-ctx.Done():
			return SendResult{}, ctx.Err()
		case <-idleTimer.C:
			return SendResult{}, errors.New("timed out waiting for receiver to join")
		case <-helloTicker.C:
			_ = pool.Broadcast(helloFrame, 3*time.Second)
		case msg := <-pool.Incoming():
			if len(msg.Data) == 0 || msg.Data[0] != MsgReady {
				continue
			}
			pB, ek, confirmB, err := decodeReady(msg.Data[1:])
			if err != nil {
				continue
			}
			ct, confirmA, k, err := sh.Complete(pB, ek, confirmB)
			if err != nil {
				if errors.Is(err, crypto.ErrMaxAttemptsExceeded) || errors.Is(err, crypto.ErrPQRequired) {
					return SendResult{}, err
				}
				continue
			}
			keys = k
			acceptFrame = encodeAccept(ct, confirmA)
			break
		}
		if acceptFrame != nil {
			break
		}
	}
	defer keys.Zeroize()
	helloTicker.Stop()
	resetIdle()

	if err := pool.Broadcast(acceptFrame, 5*time.Second); err != nil {
		return SendResult{}, fmt.Errorf("send accept: %w", err)
	}

	dataCipher, err := crypto.NewAEADCipher(keys.DataKey, keys.SessionID)
	if err != nil {
		return SendResult{}, err
	}
	ctrlCipher, err := crypto.NewAEADCipher(keys.CtrlKey, keys.SessionID)
	if err != nil {
		return SendResult{}, err
	}

	// 2. Send encrypted FileMeta and wait for Receiver's ResumeMap
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return SendResult{}, err
	}
	var ctrlSeq uint64 = 1
	metaFrame := encodeSeqFrame(MsgMeta, ctrlSeq, ctrlCipher.Seal(DirSenderToReceiver, ctrlSeq, []byte("meta"), metaBytes))
	if err := pool.Broadcast(metaFrame, 5*time.Second); err != nil {
		return SendResult{}, fmt.Errorf("send meta: %w", err)
	}

	metaTicker := time.NewTicker(1 * time.Second)
	defer metaTicker.Stop()

	acked := make([]bool, totalChunks)
	var ackedCount uint32
	var skippedResume uint32
	gotResume := false

	for !gotResume {
		select {
		case <-ctx.Done():
			return SendResult{}, ctx.Err()
		case <-idleTimer.C:
			return SendResult{}, errors.New("timed out waiting for receiver resume bitmap")
		case <-metaTicker.C:
			_ = pool.Broadcast(acceptFrame, 3*time.Second)
			_ = pool.Broadcast(metaFrame, 3*time.Second)
		case msg := <-pool.Incoming():
			if len(msg.Data) == 0 {
				continue
			}
			switch msg.Data[0] {
			case MsgResumeMap:
				seq, sealed, err := decodeSeqFrame(msg.Data[1:])
				if err != nil {
					continue
				}
				pt, err := ctrlCipher.Open(DirReceiverToSender, seq, []byte("resume"), sealed)
				if err != nil {
					continue
				}
				for i := uint32(0); i < totalChunks; i++ {
					byteIdx := int(i / 8)
					bit := byte(1 << (i % 8))
					if byteIdx < len(pt) && (pt[byteIdx]&bit) != 0 {
						acked[i] = true
						ackedCount++
						skippedResume++
					}
				}
				gotResume = true
				resetIdle()
			case MsgError:
				if errMsg, ok := tryDecodeError(ctrlCipher, DirReceiverToSender, msg.Data[1:]); ok {
					return SendResult{}, fmt.Errorf("receiver rejected transfer: %s", errMsg)
				}
			}
		}
	}
	metaTicker.Stop()

	// 3. Sliding-window chunk streaming with automatic failover & tail-latency hedging
	inFlight := make(map[uint32]*inflightChunk)
	var nextChunk uint32
	var chunksSent uint32
	var hedgedChunks uint32

	chunkBuf := make([]byte, opts.ChunkSize)
	sendChunk := func(idx uint32, excludeRelay int, isHedge bool) error {
		offset := int64(idx) * int64(opts.ChunkSize)
		toRead := int64(opts.ChunkSize)
		if offset+toRead > st.Size() {
			toRead = st.Size() - offset
		}
		buf := chunkBuf[:toRead]
		if _, err := f.ReadAt(buf, offset); err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read chunk %d: %w", idx, err)
		}

		var aad [4]byte
		binary.BigEndian.PutUint32(aad[:], idx)
		sealed := dataCipher.Seal(DirSenderToReceiver, uint64(idx), aad[:], buf)
		frame := encodeChunkFrame(idx, sealed)

		// Try up to pool.Count() relays in case the picked one just died.
		var sendErr error
		tried := excludeRelay
		for attempt := 0; attempt < pool.Count()+1; attempt++ {
			rIdx, err := pool.PickRelay(tried)
			if err != nil {
				return err
			}
			if err := pool.Send(rIdx, frame, 5*time.Second); err != nil {
				sendErr = err
				tried = rIdx
				continue
			}
			if prev, exists := inFlight[idx]; exists {
				pool.AdjustInFlight(prev.relayIdx, -1)
			}
			pool.AdjustInFlight(rIdx, +1)
			inFlight[idx] = &inflightChunk{
				relayIdx: rIdx,
				sentAt:   time.Now(),
				hedged:   isHedge,
				size:     toRead,
			}
			chunksSent++
			if isHedge {
				hedgedChunks++
			}
			return nil
		}
		if sendErr != nil {
			return sendErr
		}
		return errors.New("all relays failed while sending chunk")
	}

	fillWindow := func() error {
		for len(inFlight) < opts.WindowSize && nextChunk < totalChunks {
			if acked[nextChunk] {
				nextChunk++
				continue
			}
			if err := sendChunk(nextChunk, -1, false); err != nil {
				return err
			}
			nextChunk++
		}
		return nil
	}

	if err := fillWindow(); err != nil {
		return SendResult{}, err
	}

	hedgeTicker := time.NewTicker(120 * time.Millisecond)
	defer hedgeTicker.Stop()

	doneVerified := false
	for !doneVerified {
		select {
		case <-ctx.Done():
			return SendResult{}, ctx.Err()
		case <-idleTimer.C:
			return SendResult{}, errors.New("transfer timed out waiting for receiver progress/confirmation")
		case <-hedgeTicker.C:
			if pool.AliveCount() == 0 {
				return SendResult{}, errors.New("all relays went offline mid-transfer")
			}
			hedgeThreshold := opts.HedgeAfter
			if hedgeThreshold <= 0 {
				hedgeThreshold = 3 * pool.MinRTT()
				if hedgeThreshold < 450*time.Millisecond {
					hedgeThreshold = 450 * time.Millisecond
				}
			}
			now := time.Now()
			for idx, inf := range inFlight {
				relayDead := !pool.IsAlive(inf.relayIdx)
				timedOut := now.Sub(inf.sentAt) >= hedgeThreshold
				if relayDead || timedOut {
					if err := sendChunk(idx, inf.relayIdx, true); err != nil {
						return SendResult{}, err
					}
				}
			}
			if err := fillWindow(); err != nil {
				return SendResult{}, err
			}
		case msg := <-pool.Incoming():
			if len(msg.Data) == 0 {
				continue
			}
			switch msg.Data[0] {
			case MsgAck:
				seq, sealed, err := decodeSeqFrame(msg.Data[1:])
				if err != nil {
					continue
				}
				pt, err := ctrlCipher.Open(DirReceiverToSender, seq, []byte("ack"), sealed)
				if err != nil {
					continue
				}
				indices, err := decodeAckBatch(pt)
				if err != nil {
					continue
				}
				for _, idx := range indices {
					if idx >= totalChunks || acked[idx] {
						continue
					}
					acked[idx] = true
					ackedCount++
					if inf, ok := inFlight[idx]; ok {
						pool.AdjustInFlight(inf.relayIdx, -1)
						pool.RecordAck(msg.RelayIdx, inf.size, time.Since(inf.sentAt))
						delete(inFlight, idx)
					}
				}
				resetIdle()
				if opts.OnProgress != nil {
					opts.OnProgress(ackedCount, totalChunks, pool.AliveCount())
				}
				if err := fillWindow(); err != nil {
					return SendResult{}, err
				}
			case MsgDone:
				seq, sealed, err := decodeSeqFrame(msg.Data[1:])
				if err != nil {
					continue
				}
				pt, err := ctrlCipher.Open(DirReceiverToSender, seq, []byte("done"), sealed)
				if err != nil {
					continue
				}
				if len(pt) != 32 || hex.EncodeToString(pt) != fileHashHex {
					return SendResult{}, errors.New("receiver reported mismatched SHA-256 hash")
				}
				doneVerified = true
			case MsgError:
				if errMsg, ok := tryDecodeError(ctrlCipher, DirReceiverToSender, msg.Data[1:]); ok {
					return SendResult{}, fmt.Errorf("receiver error: %s", errMsg)
				}
			}
		}
	}

	return SendResult{
		FileName:      meta.FileName,
		FileSize:      meta.FileSize,
		FileSHA256:    meta.FileSHA256,
		TotalChunks:   totalChunks,
		ChunksSent:    chunksSent,
		HedgedChunks:  hedgedChunks,
		SkippedResume: skippedResume,
		Elapsed:       time.Since(t0),
		PQEnabled:     keys.PQEnabled,
	}, nil
}

func hashFileSHA256(f *os.File) ([32]byte, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [32]byte{}, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func tryDecodeError(c *crypto.AEADCipher, dir byte, body []byte) (string, bool) {
	seq, sealed, err := decodeSeqFrame(body)
	if err != nil {
		return "", false
	}
	pt, err := c.Open(dir, seq, []byte("err"), sealed)
	if err != nil {
		return "", false
	}
	return string(pt), true
}
