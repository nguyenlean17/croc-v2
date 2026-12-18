package swarm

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
	"sync"
	"sync/atomic"
	"time"

	"github.com/nguyenlean17/croc-v2/pkg/crypto"
	"github.com/nguyenlean17/croc-v2/pkg/transfer"
)

// ReceiveOptions configures a 1-to-N P2P Swarm receiver.
type ReceiveOptions struct {
	RelayURLs   []string
	Code        crypto.TransferCode
	OutDir      string
	Overwrite   bool
	ListenP2P   string // Local TCP listen addr for cross-seeding to other receivers
	EnablePQ    bool
	PSK         []byte
	IdleTimeout time.Duration
	TLSConfig   *tls.Config
	OnProgress  func(got, total uint32, p2pChunks, senderChunks uint32)
}

// ReceiveResult summarizes a completed swarm download for one receiver.
type ReceiveResult struct {
	PeerID          uint64
	OutputPath      string
	FileSize        int64
	FileSHA256      string
	MerkleRoot      string
	TotalChunks     uint32
	FromSenderBytes int64
	FromP2PBytes    int64
	CrossSeededOutB int64
	Elapsed         time.Duration
}

type receiverChunkStore struct {
	mu          sync.RWMutex
	partFile    *os.File
	fileSize    int64
	chunkSize   int
	totalChunks uint32
	bitmap      []byte
}

func (s *receiverChunkStore) hasLocked(idx uint32) bool {
	if idx >= s.totalChunks {
		return false
	}
	return (s.bitmap[idx/8] & (1 << (idx % 8))) != 0
}

func (s *receiverChunkStore) Has(idx uint32) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hasLocked(idx)
}

func (s *receiverChunkStore) SnapshotBitmap() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]byte(nil), s.bitmap...)
}

func (s *receiverChunkStore) WriteVerifiedChunk(idx uint32, pt []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hasLocked(idx) {
		return false, nil
	}
	offset := int64(idx) * int64(s.chunkSize)
	if _, err := s.partFile.WriteAt(pt, offset); err != nil {
		return false, err
	}
	s.bitmap[idx/8] |= 1 << (idx % 8)
	return true, nil
}

func (s *receiverChunkStore) GetChunk(idx uint32) ([]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.hasLocked(idx) {
		return nil, false
	}
	offset := int64(idx) * int64(s.chunkSize)
	toRead := int64(s.chunkSize)
	if offset+toRead > s.fileSize {
		toRead = s.fileSize - offset
	}
	buf := make([]byte, toRead)
	if _, err := s.partFile.ReadAt(buf, offset); err != nil && !errors.Is(err, io.EOF) {
		return nil, false
	}
	return buf, true
}

func (s *receiverChunkStore) PickUnseededChunk(_ []byte) (uint32, []byte, bool) {
	return 0, nil, false // Receivers only serve specific requested chunks
}

// ReceiveSwarm joins a 1-to-N swarm room, authenticates via pairwise SPAKE2+ML-KEM,
// receives the Group E2EE keys + Merkle-verified chunk hashes, downloads chunks
// with P2P-first cross-seeding, and stays online as a seeder until the swarm completes.
func ReceiveSwarm(ctx context.Context, opts ReceiveOptions) (ReceiveResult, error) {
	t0 := time.Now()
	if opts.OutDir == "" {
		opts.OutDir = "."
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 90 * time.Second
	}

	peerID, err := randomPeerID()
	if err != nil {
		return ReceiveResult{}, err
	}

	relayConn, err := dialSwarmRelay(ctx, opts.RelayURLs, opts.Code.RoomID, "receiver", peerID, opts.TLSConfig)
	if err != nil {
		return ReceiveResult{}, err
	}
	defer relayConn.Close()

	inCh := make(chan []byte, 512)
	go func() {
		defer close(inCh)
		for {
			msg, err := relayConn.ReadBinary()
			if err != nil {
				return
			}
			select {
			case inCh <- msg:
			case <-ctx.Done():
				return
			}
		}
	}()

	// 1. Pairwise SPAKE2 (+ optional ML-KEM-768) with Sender to obtain GroupWelcome
	joinFrame := encodeRouted(SenderPeerID, MsgSwarmJoin, nil)
	if err := relayConn.WriteBinary(joinFrame); err != nil {
		return ReceiveResult{}, err
	}
	joinTicker := time.NewTicker(1 * time.Second)
	defer joinTicker.Stop()

	handshakeTimeout := time.NewTimer(opts.IdleTimeout)
	defer handshakeTimeout.Stop()

	var rh *crypto.ReceiverHandshake
	var welcome GroupWelcome
	gotWelcome := false

	for !gotWelcome {
		select {
		case <-ctx.Done():
			return ReceiveResult{}, ctx.Err()
		case <-handshakeTimeout.C:
			return ReceiveResult{}, errors.New("swarm handshake timed out")
		case <-joinTicker.C:
			if rh == nil {
				_ = relayConn.WriteBinary(joinFrame)
			}
		case raw, ok := <-inCh:
			if !ok {
				return ReceiveResult{}, errors.New("relay closed during swarm handshake")
			}
			srcPeer, msgType, body, err := decodeRouted(raw)
			if err != nil || srcPeer != SenderPeerID {
				continue
			}
			switch msgType {
			case MsgSwarmHello:
				if rh != nil {
					continue
				}
				var pB, ek, confirmB []byte
				rh, pB, ek, confirmB, err = crypto.NewReceiverHandshake(crypto.HandshakeConfig{
					RoomID:     opts.Code.RoomID,
					Passphrase: opts.Code.Passphrase,
					OptionalPQ: opts.EnablePQ,
					PSK:        opts.PSK,
				}, body)
				if err != nil {
					continue
				}
				readyBody := encodeLenPrefixedSlices(pB, ek, confirmB)
				_ = relayConn.WriteBinary(encodeRouted(SenderPeerID, MsgSwarmReady, readyBody))

			case MsgSwarmAccept:
				if rh == nil {
					continue
				}
				parts, err := decodeLenPrefixedSlices(body, 3)
				if err != nil {
					continue
				}
				pairKeys, err := rh.Finish(parts[0], parts[1])
				if err != nil {
					return ReceiveResult{}, err
				}
				pairCipher, err := crypto.NewAEADCipher(pairKeys.CtrlKey, pairKeys.SessionID)
				pairKeys.Zeroize()
				if err != nil {
					return ReceiveResult{}, err
				}
				pt, err := pairCipher.Open(1, 1, []byte("swarm-welcome"), parts[2])
				if err != nil {
					return ReceiveResult{}, fmt.Errorf("decrypt group welcome: %w", err)
				}
				if err := json.Unmarshal(pt, &welcome); err != nil {
					return ReceiveResult{}, fmt.Errorf("parse group welcome: %w", err)
				}
				gotWelcome = true
			}
		}
	}
	joinTicker.Stop()

	// Verify Merkle Root over received chunk hashes!
	computedRoot := crypto.ComputeMerkleRoot(welcome.Meta.ChunkHashes)
	if hex.EncodeToString(computedRoot[:]) != welcome.Meta.MerkleRoot {
		return ReceiveResult{}, errors.New("swarm: merkle root mismatch in metadata")
	}

	groupDataCipher, err := crypto.NewAEADCipher(welcome.GroupDataKey, welcome.GroupSessionID)
	if err != nil {
		return ReceiveResult{}, err
	}
	groupCtrlCipher, err := crypto.NewAEADCipher(welcome.GroupCtrlKey, welcome.GroupSessionID)
	if err != nil {
		return ReceiveResult{}, err
	}
	defer clear(welcome.GroupDataKey[:])
	defer clear(welcome.GroupCtrlKey[:])

	// 2. Prepare disk output (.crocpart) & start our local P2P seeder server
	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return ReceiveResult{}, err
	}
	safeName := transfer.SanitizeFileName(welcome.Meta.FileName)
	finalPath := filepath.Join(opts.OutDir, safeName)
	if !opts.Overwrite {
		if _, err := os.Stat(finalPath); err == nil {
			return ReceiveResult{}, fmt.Errorf("output file %s already exists (use --overwrite)", finalPath)
		}
	}
	partPath := finalPath + ".crocpart"
	partFile, err := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
	if err != nil {
		return ReceiveResult{}, err
	}
	defer partFile.Close()
	if err := partFile.Truncate(welcome.Meta.FileSize); err != nil {
		return ReceiveResult{}, err
	}

	store := &receiverChunkStore{
		partFile:    partFile,
		fileSize:    welcome.Meta.FileSize,
		chunkSize:   welcome.Meta.ChunkSize,
		totalChunks: welcome.Meta.TotalChunks,
		bitmap:      make([]byte, (welcome.Meta.TotalChunks+7)/8),
	}

	p2pSrv, err := StartP2PServer(peerID, opts.ListenP2P, groupCtrlCipher, groupDataCipher, store)
	if err != nil {
		return ReceiveResult{}, err
	}
	defer p2pSrv.Close()

	// Unique sequence space per peer (prefix with peerID lower 32 bits to guarantee
	// non-overlapping AEAD nonces across all peers sharing GroupCtrlKey/GroupDataKey!)
	var localSeq atomic.Uint64
	nextSeq := func() uint64 {
		return (peerID << 32) | (localSeq.Add(1) & 0xffffffff)
	}

	// Track known peers & which chunks each peer holds
	var peerMu sync.RWMutex
	peerAddrs := make(map[uint64]string)
	chunkHolders := make(map[uint32][]uint64)
	allDoneCh := make(chan struct{})
	var allDoneOnce sync.Once

	announceSelf := func() {
		ann, _ := json.Marshal(PeerAnnounce{PeerID: peerID, P2PAddr: p2pSrv.Addr()})
		seq := nextSeq()
		sealed := groupCtrlCipher.Seal(DirGroupCtrl, seq, []byte("peer-ann"), ann)
		_ = relayConn.WriteBinary(encodeRouted(0, MsgSwarmPeerAnnounce, encodeSeqBody(seq, sealed)))
	}
	announceHave := func(chunkIdx uint32) {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], chunkIdx)
		seq := nextSeq()
		sealed := groupCtrlCipher.Seal(DirGroupCtrl, seq, []byte("have"), b[:])
		_ = relayConn.WriteBinary(encodeRouted(0, MsgSwarmHave, encodeSeqBody(seq, sealed)))
	}

	// Background control listener for PeerAnnounce, Have, and AllDone
	go func() {
		for raw := range inCh {
			srcPeer, msgType, body, err := decodeRouted(raw)
			if err != nil {
				continue
			}
			seq, sealed, err := decodeSeqBody(body)
			if err != nil {
				continue
			}
			switch msgType {
			case MsgSwarmPeerAnnounce:
				pt, err := groupCtrlCipher.Open(DirGroupCtrl, seq, []byte("peer-ann"), sealed)
				if err != nil {
					continue
				}
				var pa PeerAnnounce
				if err := json.Unmarshal(pt, &pa); err != nil || pa.PeerID == peerID || pa.P2PAddr == "" {
					continue
				}
				peerMu.Lock()
				_, known := peerAddrs[pa.PeerID]
				peerAddrs[pa.PeerID] = pa.P2PAddr
				peerMu.Unlock()
				if !known {
					announceSelf()
				}

			case MsgSwarmHave:
				pt, err := groupCtrlCipher.Open(DirGroupCtrl, seq, []byte("have"), sealed)
				if err != nil || len(pt) != 4 {
					continue
				}
				cIdx := binary.BigEndian.Uint32(pt)
				peerMu.Lock()
				chunkHolders[cIdx] = append(chunkHolders[cIdx], srcPeer)
				peerMu.Unlock()

			case MsgSwarmAllDone:
				if _, err := groupCtrlCipher.Open(DirGroupCtrl, seq, []byte("all-done"), sealed); err == nil {
					allDoneOnce.Do(func() { close(allDoneCh) })
				}
			}
		}
	}()

	announceSelf()

	// 3. P2P-First Swarming Download Loop
	// Always prefer pulling available chunks from fellow Receivers over P2P;
	// only pull an unseeded chunk from Sender when no peer has anything we need!
	var receivedCount uint32
	var fromSenderChunks, fromP2PChunks uint32
	var fromSenderBytes, fromP2PBytes int64

	pickPeerChunk := func() (uint32, string, bool) {
		peerMu.RLock()
		defer peerMu.RUnlock()
		// Rarest-first among chunks held by fellow receivers that we still need.
		bestChunk := uint32(0)
		bestAddr := ""
		bestHolders := int(^uint(0) >> 1)
		found := false
		for cIdx, holders := range chunkHolders {
			if store.Has(cIdx) || len(holders) == 0 {
				continue
			}
			if len(holders) < bestHolders {
				// Pick any holder with a known P2P address
				for _, h := range holders {
					if addr, ok := peerAddrs[h]; ok && addr != "" {
						bestChunk = cIdx
						bestAddr = addr
						bestHolders = len(holders)
						found = true
						break
					}
				}
			}
		}
		return bestChunk, bestAddr, found
	}

	verifyChunk := func(idx uint32, pt []byte) bool {
		if int(idx) >= len(welcome.Meta.ChunkHashes) {
			return false
		}
		sum := sha256.Sum256(pt)
		return sum == welcome.Meta.ChunkHashes[idx]
	}

	deadline := time.Now().Add(opts.IdleTimeout)
	for receivedCount < welcome.Meta.TotalChunks {
		if ctx.Err() != nil {
			return ReceiveResult{}, ctx.Err()
		}
		if time.Now().After(deadline) {
			return ReceiveResult{}, fmt.Errorf("swarm download timed out (%d/%d chunks)", receivedCount, welcome.Meta.TotalChunks)
		}

		// Try P2P peer first!
		if cIdx, peerAddr, ok := pickPeerChunk(); ok {
			pt, err := FetchChunkFromPeer(ctx, peerAddr, cIdx, groupCtrlCipher, groupDataCipher, nextSeq())
			if err == nil && verifyChunk(cIdx, pt) {
				added, werr := store.WriteVerifiedChunk(cIdx, pt)
				if werr != nil {
					return ReceiveResult{}, werr
				}
				if added {
					receivedCount++
					fromP2PChunks++
					fromP2PBytes += int64(len(pt))
					announceHave(cIdx)
					deadline = time.Now().Add(opts.IdleTimeout)
					if opts.OnProgress != nil {
						opts.OnProgress(receivedCount, welcome.Meta.TotalChunks, fromP2PChunks, fromSenderChunks)
					}
				}
				continue
			}
		}

		// No peer chunk available yet — ask Sender for a brand-new unseeded chunk!
		cIdx, pt, err := FetchAnyNewFromSender(ctx, welcome.SenderP2PAddr, store.SnapshotBitmap(), groupCtrlCipher, groupDataCipher, nextSeq())
		if err != nil {
			time.Sleep(15 * time.Millisecond)
			continue
		}
		if !verifyChunk(cIdx, pt) {
			continue
		}
		added, werr := store.WriteVerifiedChunk(cIdx, pt)
		if werr != nil {
			return ReceiveResult{}, werr
		}
		if added {
			receivedCount++
			fromSenderChunks++
			fromSenderBytes += int64(len(pt))
			announceHave(cIdx)
			deadline = time.Now().Add(opts.IdleTimeout)
			if opts.OnProgress != nil {
				opts.OnProgress(receivedCount, welcome.Meta.TotalChunks, fromP2PChunks, fromSenderChunks)
			}
		}
	}

	// 4. Verify full-file SHA-256 while keeping P2P seeder online for peers!
	if err := partFile.Sync(); err != nil {
		return ReceiveResult{}, err
	}
	if _, err := partFile.Seek(0, io.SeekStart); err != nil {
		return ReceiveResult{}, err
	}
	fh := sha256.New()
	if _, err := io.Copy(fh, partFile); err != nil {
		return ReceiveResult{}, err
	}
	gotHashHex := hex.EncodeToString(fh.Sum(nil))
	if gotHashHex != welcome.Meta.FileSHA256 {
		return ReceiveResult{}, fmt.Errorf("swarm sha256 mismatch: got %s want %s", gotHashHex, welcome.Meta.FileSHA256)
	}

	// Notify Sender we finished
	pdBytes, _ := json.Marshal(PeerDone{
		PeerID:         peerID,
		FileSHA256:     gotHashHex,
		FromSenderByte: fromSenderBytes,
		FromP2PBytes:   fromP2PBytes,
	})
	seq := nextSeq()
	sealedDone := groupCtrlCipher.Seal(DirGroupCtrl, seq, []byte("peer-done"), pdBytes)
	_ = relayConn.WriteBinary(encodeRouted(SenderPeerID, MsgSwarmPeerDone, encodeSeqBody(seq, sealedDone)))

	// Stay online seeding remaining peers until Sender broadcasts AllDone (or max 5s grace).
	select {
	case <-allDoneCh:
	case <-time.After(5 * time.Second):
	case <-ctx.Done():
	}

	_, crossSeededOut := p2pSrv.Stats()
	p2pSrv.Close()
	_ = partFile.Close()
	if opts.Overwrite {
		_ = os.Remove(finalPath)
	}
	if err := os.Rename(partPath, finalPath); err != nil {
		return ReceiveResult{}, fmt.Errorf("commit swarm file: %w", err)
	}

	return ReceiveResult{
		PeerID:          peerID,
		OutputPath:      finalPath,
		FileSize:        welcome.Meta.FileSize,
		FileSHA256:      gotHashHex,
		MerkleRoot:      welcome.Meta.MerkleRoot,
		TotalChunks:     welcome.Meta.TotalChunks,
		FromSenderBytes: fromSenderBytes,
		FromP2PBytes:    fromP2PBytes,
		CrossSeededOutB: crossSeededOut,
		Elapsed:         time.Since(t0),
	}, nil
}
