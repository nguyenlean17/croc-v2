package crypto

import (
	"crypto/sha256"
)

// ComputeMerkleRoot computes a binary SHA-256 Merkle root over per-chunk hashes.
// Domain-separated leaf (0x00) and internal node (0x01) prefixes prevent
// second-preimage attacks.
func ComputeMerkleRoot(chunkHashes [][32]byte) [32]byte {
	if len(chunkHashes) == 0 {
		return sha256.Sum256(nil)
	}
	level := make([][32]byte, len(chunkHashes))
	for i, h := range chunkHashes {
		var buf [33]byte
		buf[0] = 0x00
		copy(buf[1:], h[:])
		level[i] = sha256.Sum256(buf[:])
	}
	for len(level) > 1 {
		nextLen := (len(level) + 1) / 2
		next := make([][32]byte, nextLen)
		for i := 0; i < len(level); i += 2 {
			var buf [65]byte
			buf[0] = 0x01
			copy(buf[1:33], level[i][:])
			if i+1 < len(level) {
				copy(buf[33:65], level[i+1][:])
			} else {
				copy(buf[33:65], level[i][:])
			}
			next[i/2] = sha256.Sum256(buf[:])
		}
		level = next
	}
	return level[0]
}
