package swarm

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nguyenlean17/croc-v2/pkg/crypto"
	"github.com/nguyenlean17/croc-v2/pkg/ws"
)

// SendOptions configures a 1-to-N E2EE P2P Swarm send session.
type SendOptions struct {
	FilePath      string
	RelayURLs     []string
	Code          crypto.TransferCode
	ExpectedPeers int    // Number of receivers to wait for (default 2)
	ListenP2P     string // Local TCP listen addr for P2P seeding (default "127.0.0.1:0")
	EnablePQ      bool
	PSK           []byte
	ChunkSize     int
	IdleTimeout   time.Duration
	TLSConfig     *tls.Config
	OnPeerDone    func(doneCount, expected int, pd PeerDone)
}

// SendResult summarizes a completed 1-to-N swarm session.
type SendResult struct {
	FileName          string
	FileSize          int64
	FileSHA256        string
	MerkleRoot        string
	TotalChunks       uint32
	ExpectedPeers     int
	CompletedPeers    int
	TotalDeliveredB   int64   // FileSize * CompletedPeers
	SenderUploadedB   int64   // Actual bytes uploaded by Sender (aims for ~1x FileSize!)
	P2PCrossSeededB   int64   // Bytes exchanged directly between Receivers
	UploadRatio       float64 // SenderUploadedB / FileSize (~1.0x vs N.0x in 1-to-1 croc)
	P2POffloadPercent float64 // Percentage of total delivered bytes served via P2P
	Elapsed           time.Duration
}

type senderFileProvider struct {
	mu          sync.Mutex
	f           *os.File
	fileSize    int64
	chunkSize   int
	totalChunks uint32
	uploadCount []int
}

func (p *senderFileProvider) readChunkLocked(idx uint32) ([]byte, bool) {
	if idx >= p.totalChunks {
		return nil, false
	}
	offset := int64(idx) * int64(p.chunkSize)
	toRead := int64(p.chunkSize)
	if offset+toRead > p.fileSize {
		toRead = p.fileSize - offset
	}
	buf := make([]byte, toRead)
	if _, err := p.f.ReadAt(buf, offset); err != nil && !errors.Is(err, io.EOF) {
		return nil, false
	}
	return buf, true
}

func (p *senderFileProvider) GetChunk(idx uint32) ([]byte, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	data, ok := p.readChunkLocked(idx)
	if ok {
		p.uploadCount[idx]++
	}
	return data, ok
}

// PickUnseededChunk chooses a chunk missing from haveBitmap with the MINIMUM
// uploadCount so Sender uploads each chunk across the swarm ~once (O(1) upload!).
func (p *senderFileProvider) PickUnseededChunk(haveBitmap []byte) (uint32, []byte, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	bestIdx := -1
	bestCount := int(^uint(0) >> 1)
	for i := uint32(0); i < p.totalChunks; i++ {
		byteIdx := int(i / 8)
		bit := byte(1 << (i % 8))
		if byteIdx < len(haveBitmap) && (haveBitmap[byteIdx]&bit) != 0 {
			continue // requester already has this chunk
		}
		if p.uploadCount[i] < bestCount {
			bestCount = p.uploadCount[i]
			bestIdx = int(i)
			if bestCount == 0 {
				break // fast path: found a brand-new never-uploaded chunk
			}
		}
	}
	if bestIdx < 0 {
		return 0, nil, false
	}
	data, ok := p.readChunkLocked(uint32(bestIdx))
	if !ok {
		return 0, nil, false
	}
	p.uploadCount[bestIdx]++
	return uint32(bestIdx), data, true
}

// SendSwarm distributes a file to ExpectedPeers receivers simultaneously using
// per-peer SPAKE2+ML-KEM-768 authentication, a fresh random AES-256-GCM group
// key, Merkle-verified chunks, and P2P cross-seeding between receivers.
func SendSwarm(ctx context.Context, opts SendOptions) (SendResult, error) {
	t0 := time.Now()
	if opts.ExpectedPeers <= 0 {
		opts.ExpectedPeers = 2
	}
	if opts.ChunkSize <= 0 {
		opts.ChunkSize = DefaultSwarmChunkSize
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 90 * time.Second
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
		return SendResult{}, errors.New("sending directories is not supported")
	}

	fileHashHex, chunkHashes, err := computeFileAndChunkHashes(f, st.Size(), opts.ChunkSize)
	if err != nil {
		return SendResult{}, err
	}
	merkleRoot := crypto.ComputeMerkleRoot(chunkHashes)
	merkleRootHex := hex.EncodeToString(merkleRoot[:])

	meta := SwarmMeta{
		FileName:    filepath.Base(opts.FilePath),
		FileSize:    st.Size(),
		ChunkSize:   opts.ChunkSize,
		TotalChunks: uint32(len(chunkHashes)),
		FileSHA256:  fileHashHex,
		MerkleRoot:  merkleRootHex,
		ChunkHashes: chunkHashes,
	}

	// Generate fresh per-session random Group E2EE keys (RAM only).
	var groupSID [16]byte
	var groupDataKey, groupCtrlKey [32]byte
	if _, err := rand.Read(groupSID[:]); err != nil {
		return SendResult{}, err
	}
	if _, err := rand.Read(groupDataKey[:]); err != nil {
		return SendResult{}, err
	}
	if _, err := rand.Read(groupCtrlKey[:]); err != nil {
		return SendResult{}, err
	}
	defer clear(groupDataKey[:])
	defer clear(groupCtrlKey[:])

	groupDataCipher, err := crypto.NewAEADCipher(groupDataKey, groupSID)
	if err != nil {
		return SendResult{}, err
	}
	groupCtrlCipher, err := crypto.NewAEADCipher(groupCtrlKey, groupSID)
	if err != nil {
		return SendResult{}, err
	}

	provider := &senderFileProvider{
		f:           f,
		fileSize:    st.Size(),
		chunkSize:   opts.ChunkSize,
		totalChunks: meta.TotalChunks,
		uploadCount: make([]int, meta.TotalChunks),
	}
	p2pSrv, err := StartP2PServer(SenderPeerID, opts.ListenP2P, groupCtrlCipher, groupDataCipher, provider)
	if err != nil {
		return SendResult{}, err
	}
	defer p2pSrv.Close()

	welcome := GroupWelcome{
		GroupSessionID: groupSID,
		GroupDataKey:   groupDataKey,
		GroupCtrlKey:   groupCtrlKey,
		Meta:           meta,
		SenderP2PAddr:  p2pSrv.Addr(),
	}
	welcomeJSON, err := json.Marshal(welcome)
	if err != nil {
		return SendResult{}, err
	}
	defer clear(welcomeJSON)

	// Connect to Relay (first healthy relay in list for control plane)
	relayConn, err := dialSwarmRelay(ctx, opts.RelayURLs, opts.Code.RoomID, "sender", SenderPeerID, opts.TLSConfig)
	if err != nil {
		return SendResult{}, err
	}
	defer relayConn.Close()

	inCh := make(chan []byte, 256)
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

	handshakes := make(map[uint64]*crypto.SenderHandshake)
	completed := make(map[uint64]PeerDone)
	var ctrlSeq atomic.Uint64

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

	for len(completed) < opts.ExpectedPeers {
		select {
		case <-ctx.Done():
			return SendResult{}, ctx.Err()
		case <-idleTimer.C:
			return SendResult{}, fmt.Errorf("swarm timed out (%d/%d peers finished)", len(completed), opts.ExpectedPeers)
		case raw, ok := <-inCh:
			if !ok {
				return SendResult{}, errors.New("relay connection closed")
			}
			srcPeer, msgType, body, err := decodeRouted(raw)
			if err != nil {
				continue
			}

			switch msgType {
			case MsgSwarmJoin:
				sh, pA, err := crypto.NewSenderHandshake(crypto.HandshakeConfig{
					RoomID:     opts.Code.RoomID,
					Passphrase: opts.Code.Passphrase,
					OptionalPQ: opts.EnablePQ,
					PSK:        opts.PSK,
				})
				if err != nil {
					continue
				}
				handshakes[srcPeer] = sh
				_ = relayConn.WriteBinary(encodeRouted(srcPeer, MsgSwarmHello, pA))
				resetIdle()

			case MsgSwarmReady:
				sh, ok := handshakes[srcPeer]
				if !ok {
					continue
				}
				parts, err := decodeLenPrefixedSlices(body, 3)
				if err != nil {
					continue
				}
				ct, confirmA, peerKeys, err := sh.Complete(parts[0], parts[1], parts[2])
				if err != nil {
					continue
				}
				pairCipher, err := crypto.NewAEADCipher(peerKeys.CtrlKey, peerKeys.SessionID)
				if err != nil {
					peerKeys.Zeroize()
					continue
				}
				sealedWelcome := pairCipher.Seal(1, 1, []byte("swarm-welcome"), welcomeJSON)
				peerKeys.Zeroize()

				acceptBody := encodeLenPrefixedSlices(ct, confirmA, sealedWelcome)
				_ = relayConn.WriteBinary(encodeRouted(srcPeer, MsgSwarmAccept, acceptBody))
				delete(handshakes, srcPeer)
				resetIdle()

			case MsgSwarmPeerDone:
				seq, sealed, err := decodeSeqBody(body)
				if err != nil {
					continue
				}
				pt, err := groupCtrlCipher.Open(DirGroupCtrl, seq, []byte("peer-done"), sealed)
				if err != nil {
					continue
				}
				var pd PeerDone
				if err := json.Unmarshal(pt, &pd); err != nil {
					continue
				}
				if pd.FileSHA256 != fileHashHex {
					continue
				}
				if _, exists := completed[srcPeer]; !exists {
					completed[srcPeer] = pd
					resetIdle()
					if opts.OnPeerDone != nil {
						opts.OnPeerDone(len(completed), opts.ExpectedPeers, pd)
					}
				}
			}
		}
	}

	// Notify all peers that the entire swarm is done so seeders can exit cleanly.
	seq := ctrlSeq.Add(1)
	sealedDone := groupCtrlCipher.Seal(DirGroupCtrl, seq, []byte("all-done"), []byte("ok"))
	_ = relayConn.WriteBinary(encodeRouted(0, MsgSwarmAllDone, encodeSeqBody(seq, sealedDone)))
	time.Sleep(50 * time.Millisecond)

	_, senderUploadedB := p2pSrv.Stats()
	var totalP2PBytes int64
	for _, pd := range completed {
		totalP2PBytes += pd.FromP2PBytes
	}
	totalDelivered := meta.FileSize * int64(len(completed))
	uploadRatio := 0.0
	if meta.FileSize > 0 {
		uploadRatio = float64(senderUploadedB) / float64(meta.FileSize)
	}
	offloadPct := 0.0
	if totalDelivered > 0 {
		offloadPct = float64(totalP2PBytes) * 100.0 / float64(totalDelivered)
	}

	return SendResult{
		FileName:          meta.FileName,
		FileSize:          meta.FileSize,
		FileSHA256:        meta.FileSHA256,
		MerkleRoot:        meta.MerkleRoot,
		TotalChunks:       meta.TotalChunks,
		ExpectedPeers:     opts.ExpectedPeers,
		CompletedPeers:    len(completed),
		TotalDeliveredB:   totalDelivered,
		SenderUploadedB:   senderUploadedB,
		P2PCrossSeededB:   totalP2PBytes,
		UploadRatio:       uploadRatio,
		P2POffloadPercent: offloadPct,
		Elapsed:           time.Since(t0),
	}, nil
}

func dialSwarmRelay(ctx context.Context, relayURLs []string, roomID, role string, peerID uint64, tlsCfg *tls.Config) (*ws.Conn, error) {
	if len(relayURLs) == 0 {
		return nil, errors.New("at least one relay URL is required")
	}
	var lastErr error
	for _, raw := range relayURLs {
		raw = strings.TrimSpace(raw)
		if !strings.Contains(raw, "://") {
			raw = "ws://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil {
			lastErr = err
			continue
		}
		if u.Path == "" || u.Path == "/" {
			u.Path = "/ws"
		}
		q := u.Query()
		q.Set("room", roomID)
		q.Set("role", role)
		q.Set("peer", fmt.Sprintf("%d", peerID))
		u.RawQuery = q.Encode()

		dialCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		conn, err := ws.Dial(dialCtx, u.String(), &ws.DialOptions{TLSConfig: tlsCfg, DialTimeout: 6 * time.Second})
		cancel()
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("failed to connect to any swarm relay: %w", lastErr)
}
