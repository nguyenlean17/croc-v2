package swarm

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	SenderPeerID uint64 = 1

	DefaultSwarmChunkSize = 256 * 1024 // 256 KiB

	// Routed relay message types (prefixed with [dstPeerID(8B) || msgType(1B)])
	MsgSwarmJoin         byte = 0x20 // Receiver -> Sender: wants pairwise handshake
	MsgSwarmHello        byte = 0x21 // Sender -> Receiver: [pA]
	MsgSwarmReady        byte = 0x22 // Receiver -> Sender: [pB, ek, confirmB]
	MsgSwarmAccept       byte = 0x23 // Sender -> Receiver: [ct, confirmA, sealed(GroupWelcome)]
	MsgSwarmPeerAnnounce byte = 0x24 // Broadcast (GroupCtrlKey): JSON PeerAnnounce
	MsgSwarmHave         byte = 0x25 // Broadcast (GroupCtrlKey): [chunkIdx(4B)]
	MsgSwarmPeerDone     byte = 0x26 // Receiver -> Sender (GroupCtrlKey): JSON PeerDone
	MsgSwarmAllDone      byte = 0x27 // Sender -> All (GroupCtrlKey): all expected peers finished

	// Direct P2P TCP chunk exchange message types (length-prefixed)
	P2PReqSpecific byte = 0x30 // [seq(8) || sealed(chunkIdx(4))]
	P2PReqAnyNew   byte = 0x31 // [seq(8) || sealed(haveBitmap)] — asks Sender for an unseeded chunk
	P2PRespChunk   byte = 0x32 // [seq(8) || sealed(status(1) || chunkIdx(4) || chunkData)]

	P2PStatusOK       byte = 0
	P2PStatusNotFound byte = 1

	DirGroupData byte = 10
	DirGroupCtrl byte = 11
	DirP2PReq    byte = 12
	DirP2PResp   byte = 13
)

// SwarmMeta describes the file and carries per-chunk SHA-256 hashes + Merkle Root
// so every peer can verify P2P chunks against Sender's authenticated tree.
type SwarmMeta struct {
	FileName    string     `json:"file_name"`
	FileSize    int64      `json:"file_size"`
	ChunkSize   int        `json:"chunk_size"`
	TotalChunks uint32     `json:"total_chunks"`
	FileSHA256  string     `json:"file_sha256"`
	MerkleRoot  string     `json:"merkle_root"`
	ChunkHashes [][32]byte `json:"chunk_hashes"`
}

// GroupWelcome is encrypted under the pairwise SPAKE2+ML-KEM session key and
// delivered by Sender to each authenticated Receiver.
type GroupWelcome struct {
	GroupSessionID [16]byte  `json:"group_session_id"`
	GroupDataKey   [32]byte  `json:"group_data_key"`
	GroupCtrlKey   [32]byte  `json:"group_ctrl_key"`
	Meta           SwarmMeta `json:"meta"`
	SenderP2PAddr  string    `json:"sender_p2p_addr"`
}

// PeerAnnounce advertises an authenticated peer's direct P2P TCP endpoint.
type PeerAnnounce struct {
	PeerID  uint64 `json:"peer_id"`
	P2PAddr string `json:"p2p_addr"`
}

// PeerDone reports receiver completion and P2P offload metrics to Sender.
type PeerDone struct {
	PeerID         uint64 `json:"peer_id"`
	FileSHA256     string `json:"file_sha256"`
	FromSenderByte int64  `json:"from_sender_bytes"`
	FromP2PBytes   int64  `json:"from_p2p_bytes"`
}

func randomPeerID() (uint64, error) {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		v := binary.BigEndian.Uint64(b[:])
		if v > 1 { // 0 = broadcast, 1 = sender
			return v, nil
		}
	}
}

func encodeRouted(dstPeerID uint64, msgType byte, body []byte) []byte {
	out := make([]byte, 9+len(body))
	binary.BigEndian.PutUint64(out[0:8], dstPeerID)
	out[8] = msgType
	copy(out[9:], body)
	return out
}

func decodeRouted(raw []byte) (srcPeerID uint64, msgType byte, body []byte, err error) {
	if len(raw) < 9 {
		return 0, 0, nil, errors.New("swarm: truncated routed frame")
	}
	return binary.BigEndian.Uint64(raw[0:8]), raw[8], raw[9:], nil
}

func encodeLenPrefixedSlices(slices ...[]byte) []byte {
	total := 0
	for _, s := range slices {
		total += 4 + len(s)
	}
	out := make([]byte, 0, total)
	for _, s := range slices {
		out = binary.BigEndian.AppendUint32(out, uint32(len(s)))
		out = append(out, s...)
	}
	return out
}

func decodeLenPrefixedSlices(raw []byte, count int) ([][]byte, error) {
	out := make([][]byte, count)
	off := 0
	for i := 0; i < count; i++ {
		if off+4 > len(raw) {
			return nil, fmt.Errorf("swarm: truncated slice %d header", i)
		}
		n := int(binary.BigEndian.Uint32(raw[off : off+4]))
		off += 4
		if n < 0 || off+n > len(raw) {
			return nil, fmt.Errorf("swarm: truncated slice %d body", i)
		}
		out[i] = raw[off : off+n]
		off += n
	}
	if off != len(raw) {
		return nil, errors.New("swarm: trailing bytes")
	}
	return out, nil
}

func encodeSeqBody(seq uint64, sealed []byte) []byte {
	out := make([]byte, 8+len(sealed))
	binary.BigEndian.PutUint64(out[0:8], seq)
	copy(out[8:], sealed)
	return out
}

func decodeSeqBody(body []byte) (uint64, []byte, error) {
	if len(body) < 8 {
		return 0, nil, errors.New("swarm: truncated seq body")
	}
	return binary.BigEndian.Uint64(body[0:8]), body[8:], nil
}

func computeFileAndChunkHashes(f *os.File, fileSize int64, chunkSize int) (fileHashHex string, chunkHashes [][32]byte, err error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", nil, err
	}
	totalChunks := uint32(0)
	if fileSize > 0 {
		totalChunks = uint32((fileSize + int64(chunkSize) - 1) / int64(chunkSize))
	}
	chunkHashes = make([][32]byte, totalChunks)
	fileHasher := sha256.New()
	buf := make([]byte, chunkSize)

	for i := uint32(0); i < totalChunks; i++ {
		toRead := int64(chunkSize)
		offset := int64(i) * int64(chunkSize)
		if offset+toRead > fileSize {
			toRead = fileSize - offset
		}
		slice := buf[:toRead]
		if _, err := io.ReadFull(f, slice); err != nil {
			return "", nil, fmt.Errorf("hash chunk %d: %w", i, err)
		}
		fileHasher.Write(slice)
		chunkHashes[i] = sha256.Sum256(slice)
	}
	return hex.EncodeToString(fileHasher.Sum(nil)), chunkHashes, nil
}
