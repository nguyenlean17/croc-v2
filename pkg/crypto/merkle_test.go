package crypto

import (
	"crypto/sha256"
	"testing"
)

func TestComputeMerkleRoot(t *testing.T) {
	hashes := make([][32]byte, 5)
	for i := range hashes {
		hashes[i] = sha256.Sum256([]byte{byte(i), byte(i + 1)})
	}
	r1 := ComputeMerkleRoot(hashes)
	r2 := ComputeMerkleRoot(hashes)
	if r1 != r2 {
		t.Fatal("merkle root must be deterministic")
	}

	// Flipping a single bit in any leaf must change the root
	hashes[3][0] ^= 0x01
	r3 := ComputeMerkleRoot(hashes)
	if r1 == r3 {
		t.Fatal("merkle root did not change on leaf modification")
	}
}
