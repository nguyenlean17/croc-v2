package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
)

// AEADCipher wraps AES-256-GCM with deterministic direction+counter nonces
// and domain-separated AAD to guarantee nonce uniqueness across all chunks
// and control frames in a session.
type AEADCipher struct {
	aead      cipher.AEAD
	sessionID [16]byte
}

// NewAEADCipher creates an AES-256-GCM cipher bound to sessionID.
func NewAEADCipher(key [32]byte, sessionID [16]byte) (*AEADCipher, error) {
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return &AEADCipher{aead: gcm, sessionID: sessionID}, nil
}

// Seal encrypts plaintext under (direction, seq) with AAD = sessionID || direction || seq || extraAAD.
// Nonce is 12 bytes: [direction(1B) || 0x00(3B) || seq(8B)].
func (c *AEADCipher) Seal(direction byte, seq uint64, extraAAD, plaintext []byte) []byte {
	var nonce [12]byte
	nonce[0] = direction
	binary.BigEndian.PutUint64(nonce[4:12], seq)

	aad := make([]byte, 0, 16+1+8+len(extraAAD))
	aad = append(aad, c.sessionID[:]...)
	aad = append(aad, direction)
	aad = binary.BigEndian.AppendUint64(aad, seq)
	aad = append(aad, extraAAD...)

	return c.aead.Seal(nil, nonce[:], plaintext, aad)
}

// Open decrypts and authenticates ciphertext under (direction, seq, extraAAD).
func (c *AEADCipher) Open(direction byte, seq uint64, extraAAD, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < c.aead.Overhead() {
		return nil, errors.New("aead: ciphertext too short")
	}
	var nonce [12]byte
	nonce[0] = direction
	binary.BigEndian.PutUint64(nonce[4:12], seq)

	aad := make([]byte, 0, 16+1+8+len(extraAAD))
	aad = append(aad, c.sessionID[:]...)
	aad = append(aad, direction)
	aad = binary.BigEndian.AppendUint64(aad, seq)
	aad = append(aad, extraAAD...)

	pt, err := c.aead.Open(nil, nonce[:], ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("aead: authentication failed: %w", err)
	}
	return pt, nil
}
