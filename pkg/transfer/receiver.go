package transfer

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/nguyenlean17/croc-v2/pkg/crypto"
)

// ReceiveOptions configures a multi-relay file receive operation.
type ReceiveOptions struct {
	RelayURLs   []string
	Code        crypto.TransferCode
	OutDir      string
	Overwrite   bool
	EnablePQ    bool
	PSK         []byte
	IdleTimeout time.Duration
	TLSConfig   *tls.Config
	OnProgress  func(received, total uint32, activeRelays int)
}

// ReceiveResult summarizes a completed receive.
type ReceiveResult struct {
	OutputPath    string
	FileSize      int64
	FileSHA256    string
	TotalChunks   uint32
	ResumedChunks uint32
	Elapsed       time.Duration
	PQEnabled     bool
}

const resumeMagic = "CROCV2R1"

// Receive joins the relay pool, completes E2EE PAKE (+ optional ML-KEM-768),
// streams chunks directly to disk (constant bounded RAM), supports resuming
// interrupted transfers via .crocpart + .crocresume, verifies SHA-256, and
// atomically commits the output file.
func Receive(ctx context.Context, opts ReceiveOptions) (ReceiveResult, error) {
	t0 := time.Now()
	if opts.OutDir == "" {
		opts.OutDir = "."
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 60 * time.Second
	}

	pool, err := DialRelayPool(ctx, opts.RelayURLs, opts.Code.RoomID, "receiver", opts.TLSConfig)
	if err != nil {
		return ReceiveResult{}, err
	}
	defer pool.Close()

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

	// 1. Wait for MsgHello, reply with MsgReady, wait for MsgAccept
	var rh *crypto.ReceiverHandshake
	var readyFrame []byte
	var keys crypto.SessionKeys
	handshakeDone := false

	for !handshakeDone {
		select {
		case <-ctx.Done():
			return ReceiveResult{}, ctx.Err()
		case <-idleTimer.C:
			return ReceiveResult{}, errors.New("timed out during handshake")
		case msg := <-pool.Incoming():
			if len(msg.Data) == 0 {
				continue
			}
			switch msg.Data[0] {
			case MsgHello:
				if rh != nil {
					// Re-send our Ready frame in case Sender missed it.
					_ = pool.Broadcast(readyFrame, 3*time.Second)
					continue
				}
				var pB, ek, confirmB []byte
				var err error
				rh, pB, ek, confirmB, err = crypto.NewReceiverHandshake(crypto.HandshakeConfig{
					RoomID:     opts.Code.RoomID,
					Passphrase: opts.Code.Passphrase,
					OptionalPQ: opts.EnablePQ,
					PSK:        opts.PSK,
				}, msg.Data[1:])
				if err != nil {
					continue
				}
				readyFrame = encodeReady(pB, ek, confirmB)
				if err := pool.Broadcast(readyFrame, 5*time.Second); err != nil {
					return ReceiveResult{}, fmt.Errorf("send ready: %w", err)
				}
				resetIdle()
			case MsgAccept:
				if rh == nil {
					continue
				}
				ct, confirmA, err := decodeAccept(msg.Data[1:])
				if err != nil {
					continue
				}
				k, err := rh.Finish(ct, confirmA)
				if err != nil {
					if errors.Is(err, crypto.ErrMaxAttemptsExceeded) || errors.Is(err, crypto.ErrPQRequired) {
						return ReceiveResult{}, err
					}
					continue
				}
				keys = k
				handshakeDone = true
				resetIdle()
			}
		}
	}
	defer keys.Zeroize()

	dataCipher, err := crypto.NewAEADCipher(keys.DataKey, keys.SessionID)
	if err != nil {
		return ReceiveResult{}, err
	}
	ctrlCipher, err := crypto.NewAEADCipher(keys.CtrlKey, keys.SessionID)
	if err != nil {
		return ReceiveResult{}, err
	}

	var ctrlSeq atomic.Uint64
	sendCtrl := func(msgType byte, aad string, payload []byte, preferredRelay int) error {
		seq := ctrlSeq.Add(1)
		sealed := ctrlCipher.Seal(DirReceiverToSender, seq, []byte(aad), payload)
		frame := encodeSeqFrame(msgType, seq, sealed)
		if preferredRelay >= 0 && pool.IsAlive(preferredRelay) {
			if err := pool.Send(preferredRelay, frame, 4*time.Second); err == nil {
				return nil
			}
		}
		return pool.Broadcast(frame, 4*time.Second)
	}

	// 2. Wait for encrypted FileMeta
	var meta FileMeta
	gotMeta := false
	for !gotMeta {
		select {
		case <-ctx.Done():
			return ReceiveResult{}, ctx.Err()
		case <-idleTimer.C:
			return ReceiveResult{}, errors.New("timed out waiting for file metadata")
		case msg := <-pool.Incoming():
			if len(msg.Data) == 0 || msg.Data[0] != MsgMeta {
				continue
			}
			seq, sealed, err := decodeSeqFrame(msg.Data[1:])
			if err != nil {
				continue
			}
			pt, err := ctrlCipher.Open(DirSenderToReceiver, seq, []byte("meta"), sealed)
			if err != nil {
				continue
			}
			if err := json.Unmarshal(pt, &meta); err != nil {
				continue
			}
			if meta.FileSize < 0 || meta.ChunkSize <= 0 || meta.ChunkSize > 2<<20 {
				_ = sendCtrl(MsgError, "err", []byte("invalid file metadata"), -1)
				return ReceiveResult{}, errors.New("invalid file metadata from sender")
			}
			gotMeta = true
			resetIdle()
		}
	}

	// 3. Prepare output path, check overwrite, and load any matching Resume state
	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return ReceiveResult{}, fmt.Errorf("mkdir %s: %w", opts.OutDir, err)
	}
	safeName := SanitizeFileName(meta.FileName)
	finalPath := filepath.Join(opts.OutDir, safeName)
	if !opts.Overwrite {
		if _, err := os.Stat(finalPath); err == nil {
			_ = sendCtrl(MsgError, "err", []byte("output file already exists (use --overwrite)"), -1)
			return ReceiveResult{}, fmt.Errorf("output file %s already exists (use --overwrite)", finalPath)
		}
	}

	partPath := finalPath + ".crocpart"
	resumePath := finalPath + ".crocresume"
	bitmapLen := int((meta.TotalChunks + 7) / 8)
	bitmap := make([]byte, bitmapLen)
	var receivedCount uint32
	var resumedCount uint32

	if loaded, cnt, ok := loadResumeState(resumePath, partPath, meta); ok {
		bitmap = loaded
		receivedCount = cnt
		resumedCount = cnt
	}

	partFile, err := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return ReceiveResult{}, fmt.Errorf("open part file: %w", err)
	}
	defer partFile.Close()
	if err := partFile.Truncate(meta.FileSize); err != nil {
		return ReceiveResult{}, fmt.Errorf("preallocate part file: %w", err)
	}

	// Send ResumeMap to sender
	if err := sendCtrl(MsgResumeMap, "resume", bitmap, -1); err != nil {
		return ReceiveResult{}, fmt.Errorf("send resume bitmap: %w", err)
	}

	// 4. Receive chunks directly to disk (constant RAM) with batched ACKs
	pendingAcks := make([]uint32, 0, 16)
	lastAckRelay := -1
	ackTicker := time.NewTicker(25 * time.Millisecond)
	defer ackTicker.Stop()

	flushAcks := func() {
		if len(pendingAcks) == 0 {
			return
		}
		batch := encodeAckBatch(pendingAcks)
		pendingAcks = pendingAcks[:0]
		_ = sendCtrl(MsgAck, "ack", batch, lastAckRelay)
	}

	chunksSinceSave := 0
	for receivedCount < meta.TotalChunks {
		select {
		case <-ctx.Done():
			_ = saveResumeState(resumePath, meta, bitmap)
			return ReceiveResult{}, ctx.Err()
		case <-idleTimer.C:
			_ = saveResumeState(resumePath, meta, bitmap)
			return ReceiveResult{}, errors.New("timed out receiving chunks")
		case <-ackTicker.C:
			flushAcks()
		case msg := <-pool.Incoming():
			if len(msg.Data) == 0 {
				continue
			}
			switch msg.Data[0] {
			case MsgMeta:
				// Sender retried meta; resend resume bitmap.
				_ = sendCtrl(MsgResumeMap, "resume", bitmap, msg.RelayIdx)
			case MsgChunk:
				idx, sealed, err := decodeChunkFrame(msg.Data[1:])
				if err != nil || idx >= meta.TotalChunks {
					continue
				}
				byteIdx := int(idx / 8)
				bit := byte(1 << (idx % 8))
				if (bitmap[byteIdx] & bit) != 0 {
					// Duplicate / hedged chunk: still ACK so sender clears in-flight.
					pendingAcks = append(pendingAcks, idx)
					lastAckRelay = msg.RelayIdx
					if len(pendingAcks) >= 8 {
						flushAcks()
					}
					continue
				}

				var aad [4]byte
				binary.BigEndian.PutUint32(aad[:], idx)
				pt, err := dataCipher.Open(DirSenderToReceiver, uint64(idx), aad[:], sealed)
				if err != nil {
					// Tampered chunk — drop silently.
					continue
				}

				offset := int64(idx) * int64(meta.ChunkSize)
				expectedLen := int64(meta.ChunkSize)
				if offset+expectedLen > meta.FileSize {
					expectedLen = meta.FileSize - offset
				}
				if int64(len(pt)) != expectedLen {
					continue
				}
				if _, err := partFile.WriteAt(pt, offset); err != nil {
					_ = saveResumeState(resumePath, meta, bitmap)
					_ = sendCtrl(MsgError, "err", []byte("disk write failed"), -1)
					return ReceiveResult{}, fmt.Errorf("write chunk %d: %w", idx, err)
				}

				bitmap[byteIdx] |= bit
				receivedCount++
				chunksSinceSave++
				if chunksSinceSave >= 16 {
					_ = saveResumeState(resumePath, meta, bitmap)
					chunksSinceSave = 0
				}

				resetIdle()
				pendingAcks = append(pendingAcks, idx)
				lastAckRelay = msg.RelayIdx
				if len(pendingAcks) >= 8 || receivedCount == meta.TotalChunks {
					flushAcks()
				}
				if opts.OnProgress != nil {
					opts.OnProgress(receivedCount, meta.TotalChunks, pool.AliveCount())
				}
			}
		}
	}
	flushAcks()

	// 5. Sync, verify full-file SHA-256, commit atomically, then send MsgDone
	if err := partFile.Sync(); err != nil {
		return ReceiveResult{}, fmt.Errorf("sync part file: %w", err)
	}
	gotHash, err := hashFileSHA256(partFile)
	if err != nil {
		return ReceiveResult{}, fmt.Errorf("hash received file: %w", err)
	}
	gotHashHex := hex.EncodeToString(gotHash[:])
	if gotHashHex != meta.FileSHA256 {
		_ = sendCtrl(MsgError, "err", []byte("sha256 mismatch"), -1)
		return ReceiveResult{}, fmt.Errorf("sha256 mismatch: got %s want %s", gotHashHex, meta.FileSHA256)
	}

	_ = partFile.Close()
	if opts.Overwrite {
		_ = os.Remove(finalPath)
	}
	if err := os.Rename(partPath, finalPath); err != nil {
		return ReceiveResult{}, fmt.Errorf("commit file: %w", err)
	}
	_ = os.Remove(resumePath)

	// Broadcast MsgDone across all live relays so sender exits cleanly.
	_ = sendCtrl(MsgDone, "done", gotHash[:], -1)
	time.Sleep(60 * time.Millisecond)

	return ReceiveResult{
		OutputPath:    finalPath,
		FileSize:      meta.FileSize,
		FileSHA256:    gotHashHex,
		TotalChunks:   meta.TotalChunks,
		ResumedChunks: resumedCount,
		Elapsed:       time.Since(t0),
		PQEnabled:     keys.PQEnabled,
	}, nil
}

func saveResumeState(resumePath string, meta FileMeta, bitmap []byte) error {
	hashBytes, err := hex.DecodeString(meta.FileSHA256)
	if err != nil || len(hashBytes) != 32 {
		return errors.New("invalid hash")
	}
	buf := make([]byte, 0, len(resumeMagic)+32+8+4+len(bitmap))
	buf = append(buf, []byte(resumeMagic)...)
	buf = append(buf, hashBytes...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(meta.FileSize))
	buf = binary.BigEndian.AppendUint32(buf, uint32(meta.ChunkSize))
	buf = append(buf, bitmap...)
	return os.WriteFile(resumePath, buf, 0o600)
}

func loadResumeState(resumePath, partPath string, meta FileMeta) ([]byte, uint32, bool) {
	pInfo, err := os.Stat(partPath)
	if err != nil || pInfo.Size() != meta.FileSize {
		return nil, 0, false
	}
	raw, err := os.ReadFile(resumePath)
	headerLen := len(resumeMagic) + 32 + 8 + 4
	expectedBitmapLen := int((meta.TotalChunks + 7) / 8)
	if err != nil || len(raw) != headerLen+expectedBitmapLen {
		return nil, 0, false
	}
	if string(raw[:len(resumeMagic)]) != resumeMagic {
		return nil, 0, false
	}
	off := len(resumeMagic)
	if hex.EncodeToString(raw[off:off+32]) != meta.FileSHA256 {
		return nil, 0, false
	}
	off += 32
	if int64(binary.BigEndian.Uint64(raw[off:off+8])) != meta.FileSize {
		return nil, 0, false
	}
	off += 8
	if int(binary.BigEndian.Uint32(raw[off:off+4])) != meta.ChunkSize {
		return nil, 0, false
	}
	off += 4

	bitmap := append([]byte(nil), raw[off:]...)
	var count uint32
	for i := uint32(0); i < meta.TotalChunks; i++ {
		if (bitmap[i/8] & (1 << (i % 8))) != 0 {
			count++
		}
	}
	return bitmap, count, count > 0
}
