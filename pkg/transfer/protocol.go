package transfer

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	DefaultChunkSize  = 256 * 1024 // 256 KiB per chunk
	DefaultWindowSize = 16         // 16 in-flight chunks (~4 MiB in flight)

	DirSenderToReceiver byte = 1
	DirReceiverToSender byte = 2

	MsgHello     byte = 0x01 // [pA]
	MsgReady     byte = 0x02 // [pB_len(2) || pB || ek_len(2) || ek || cB_len(2) || cB]
	MsgAccept    byte = 0x03 // [ct_len(2) || ct || cA_len(2) || cA]
	MsgMeta      byte = 0x10 // [seq(8) || sealed(JSON FileMeta)]
	MsgResumeMap byte = 0x11 // [seq(8) || sealed(bitset bytes)]
	MsgChunk     byte = 0x12 // [chunkIdx(4) || sealed(chunk bytes)]
	MsgAck       byte = 0x13 // [seq(8) || sealed(count(2) || chunkIdx(4)...)]
	MsgDone      byte = 0x14 // [seq(8) || sealed(fileSHA256(32))]
	MsgError     byte = 0x15 // [seq(8) || sealed(error string)]
)

// FileMeta describes the file being transferred.
type FileMeta struct {
	FileName    string `json:"file_name"`
	FileSize    int64  `json:"file_size"`
	ChunkSize   int    `json:"chunk_size"`
	TotalChunks uint32 `json:"total_chunks"`
	FileSHA256  string `json:"file_sha256"`
}

func encodeFrame(msgType byte, body []byte) []byte {
	out := make([]byte, 1+len(body))
	out[0] = msgType
	copy(out[1:], body)
	return out
}

func encodeReady(pB, ek, confirmB []byte) []byte {
	buf := make([]byte, 0, 1+6+len(pB)+len(ek)+len(confirmB))
	buf = append(buf, MsgReady)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(pB)))
	buf = append(buf, pB...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(ek)))
	buf = append(buf, ek...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(confirmB)))
	buf = append(buf, confirmB...)
	return buf
}

func decodeReady(body []byte) (pB, ek, confirmB []byte, err error) {
	readSlice := func(b []byte) ([]byte, []byte, error) {
		if len(b) < 2 {
			return nil, nil, errors.New("truncated ready frame")
		}
		n := int(binary.BigEndian.Uint16(b[:2]))
		if len(b) < 2+n {
			return nil, nil, errors.New("truncated ready slice")
		}
		return b[2 : 2+n], b[2+n:], nil
	}
	pB, rest, err := readSlice(body)
	if err != nil {
		return nil, nil, nil, err
	}
	ek, rest, err = readSlice(rest)
	if err != nil {
		return nil, nil, nil, err
	}
	confirmB, rest, err = readSlice(rest)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(rest) != 0 {
		return nil, nil, nil, errors.New("trailing bytes in ready frame")
	}
	return pB, ek, confirmB, nil
}

func encodeAccept(ct, confirmA []byte) []byte {
	buf := make([]byte, 0, 1+4+len(ct)+len(confirmA))
	buf = append(buf, MsgAccept)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(ct)))
	buf = append(buf, ct...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(confirmA)))
	buf = append(buf, confirmA...)
	return buf
}

func decodeAccept(body []byte) (ct, confirmA []byte, err error) {
	if len(body) < 2 {
		return nil, nil, errors.New("truncated accept frame")
	}
	ctLen := int(binary.BigEndian.Uint16(body[:2]))
	if len(body) < 2+ctLen+2 {
		return nil, nil, errors.New("truncated accept ct")
	}
	ct = body[2 : 2+ctLen]
	rest := body[2+ctLen:]
	cALen := int(binary.BigEndian.Uint16(rest[:2]))
	if len(rest) != 2+cALen {
		return nil, nil, errors.New("invalid accept confirmA length")
	}
	return ct, rest[2:], nil
}

func encodeSeqFrame(msgType byte, seq uint64, sealed []byte) []byte {
	buf := make([]byte, 1+8+len(sealed))
	buf[0] = msgType
	binary.BigEndian.PutUint64(buf[1:9], seq)
	copy(buf[9:], sealed)
	return buf
}

func decodeSeqFrame(body []byte) (uint64, []byte, error) {
	if len(body) < 8 {
		return 0, nil, errors.New("truncated seq frame")
	}
	return binary.BigEndian.Uint64(body[:8]), body[8:], nil
}

func encodeChunkFrame(chunkIdx uint32, sealed []byte) []byte {
	buf := make([]byte, 1+4+len(sealed))
	buf[0] = MsgChunk
	binary.BigEndian.PutUint32(buf[1:5], chunkIdx)
	copy(buf[5:], sealed)
	return buf
}

func decodeChunkFrame(body []byte) (uint32, []byte, error) {
	if len(body) < 4 {
		return 0, nil, errors.New("truncated chunk frame")
	}
	return binary.BigEndian.Uint32(body[:4]), body[4:], nil
}

func encodeAckBatch(indices []uint32) []byte {
	buf := make([]byte, 2+4*len(indices))
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(indices)))
	for i, idx := range indices {
		binary.BigEndian.PutUint32(buf[2+4*i:6+4*i], idx)
	}
	return buf
}

func decodeAckBatch(raw []byte) ([]uint32, error) {
	if len(raw) < 2 {
		return nil, errors.New("truncated ack batch")
	}
	n := int(binary.BigEndian.Uint16(raw[0:2]))
	if len(raw) != 2+4*n {
		return nil, fmt.Errorf("invalid ack batch len=%d for count=%d", len(raw), n)
	}
	out := make([]uint32, n)
	for i := 0; i < n; i++ {
		out[i] = binary.BigEndian.Uint32(raw[2+4*i : 6+4*i])
	}
	return out, nil
}

// SanitizeFileName strips directory traversal, illegal Windows/Unix characters,
// trailing dots/spaces, and Windows reserved device names (CON, NUL, COM1, ...).
func SanitizeFileName(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = filepath.Base(name)

	var sb strings.Builder
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			continue
		}
		switch r {
		case '<', '>', ':', '"', '/', '\\', '|', '?', '*':
			sb.WriteByte('_')
		default:
			sb.WriteRune(r)
		}
	}
	clean := strings.TrimLeft(sb.String(), ".")
	clean = strings.TrimRight(clean, ". ")
	if clean == "" || clean == "." || clean == ".." {
		return "received.bin"
	}

	upper := strings.ToUpper(clean)
	base := upper
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	switch base {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		clean = "_" + clean
	}
	return clean
}
