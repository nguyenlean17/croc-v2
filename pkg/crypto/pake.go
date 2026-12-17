package crypto

import (
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sync"
)

// RFC 9382 Section 4 — Standard P-256 generator points M and N for SPAKE2.
const (
	spake2P256MHex = "02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"
	spake2P256NHex = "03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"

	MaxPAKEAttempts = 4
	PBKDF2Iters     = 100_000
)

var (
	p256Curve = elliptic.P256()
	pointMx   *big.Int
	pointMy   *big.Int
	pointNx   *big.Int
	pointNy   *big.Int

	ErrMaxAttemptsExceeded = errors.New("pake: maximum online authentication attempts exceeded")
	ErrInvalidPeerPoint    = errors.New("pake: invalid peer elliptic curve point")
	ErrKeyConfirmFailed    = errors.New("pake: key confirmation failed (wrong passphrase or tampering)")
	ErrPQRequired          = errors.New("pake: peer attempted downgrade without ML-KEM-768")
)

func init() {
	mBytes, err := hex.DecodeString(spake2P256MHex)
	if err != nil {
		panic(err)
	}
	pointMx, pointMy = elliptic.UnmarshalCompressed(p256Curve, mBytes)
	if pointMx == nil {
		panic("failed to unmarshal RFC 9382 P-256 point M")
	}

	nBytes, err := hex.DecodeString(spake2P256NHex)
	if err != nil {
		panic(err)
	}
	pointNx, pointNy = elliptic.UnmarshalCompressed(p256Curve, nBytes)
	if pointNx == nil {
		panic("failed to unmarshal RFC 9382 P-256 point N")
	}
}

// SessionKeys holds the derived symmetric keys after a successful handshake.
type SessionKeys struct {
	SessionID [16]byte
	DataKey   [32]byte // AES-256-GCM key for file chunks
	CtrlKey   [32]byte // AES-256-GCM key for control messages
	PQEnabled bool
}

// Zeroize overwrites key material in memory (best-effort in Go).
func (k *SessionKeys) Zeroize() {
	clear(k.DataKey[:])
	clear(k.CtrlKey[:])
}

// HandshakeConfig configures a SPAKE2 (+ optional ML-KEM-768) handshake.
type HandshakeConfig struct {
	RoomID     string
	Passphrase string
	OptionalPQ bool   // If true, use hybrid SPAKE2-P256 + ML-KEM-768
	PSK        []byte // Optional pre-shared key for active post-quantum authentication
}

// SenderHandshake manages the Initiator (A) side of SPAKE2 + optional ML-KEM-768.
type SenderHandshake struct {
	mu       sync.Mutex
	cfg      HandshakeConfig
	w        *big.Int
	x        *big.Int
	pA       []byte // 33-byte compressed P-256 point
	attempts int
	done     bool
}

// ReceiverHandshake manages the Responder (B) side of SPAKE2 + optional ML-KEM-768.
type ReceiverHandshake struct {
	mu       sync.Mutex
	cfg      HandshakeConfig
	w        *big.Int
	y        *big.Int
	pA       []byte
	pB       []byte
	kPoint   []byte
	dk       *mlkem.DecapsulationKey768
	ek       []byte
	attempts int
	done     bool
}

func deriveW(roomID, passphrase string) (*big.Int, error) {
	salt := append([]byte("croc-v2:spake2:p256:v1:"), []byte(roomID)...)
	raw, err := pbkdf2.Key(sha256.New, passphrase, salt, PBKDF2Iters, 48)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	n := p256Curve.Params().N
	w := new(big.Int).SetBytes(raw)
	w.Mod(w, n)
	if w.Sign() == 0 {
		w.SetInt64(1)
	}
	return w, nil
}

func randomScalar() (*big.Int, error) {
	n := p256Curve.Params().N
	nMinus1 := new(big.Int).Sub(n, big.NewInt(1))
	k, err := rand.Int(rand.Reader, nMinus1)
	if err != nil {
		return nil, err
	}
	return k.Add(k, big.NewInt(1)), nil
}

func scalarBytes32(s *big.Int) []byte {
	out := make([]byte, 32)
	s.FillBytes(out)
	return out
}

func appendLP(dst []byte, b []byte) []byte {
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(b)))
	dst = append(dst, lb[:]...)
	return append(dst, b...)
}

func buildTranscript(roomID string, pA, pB, kPoint, wBytes, ek, ct []byte) []byte {
	var tr []byte
	tr = appendLP(tr, []byte("croc-v2-spake2-p256"))
	tr = appendLP(tr, []byte(roomID))
	tr = appendLP(tr, pA)
	tr = appendLP(tr, pB)
	tr = appendLP(tr, kPoint)
	tr = appendLP(tr, wBytes)
	tr = appendLP(tr, ek)
	tr = appendLP(tr, ct)
	return tr
}

func deriveConfirmKeys(kPoint, wBytes, psk, tr []byte) (cAKey, cBKey []byte, err error) {
	var ikm []byte
	ikm = append(ikm, kPoint...)
	ikm = append(ikm, wBytes...)
	if len(psk) > 0 {
		ikm = append(ikm, psk...)
	}
	defer clear(ikm)

	trHash := sha256.Sum256(tr)
	prk, err := hkdf.Extract(sha256.New, ikm, trHash[:])
	if err != nil {
		return nil, nil, err
	}
	defer clear(prk)

	cAKey, err = hkdf.Expand(sha256.New, prk, "confirm-sender", 32)
	if err != nil {
		return nil, nil, err
	}
	cBKey, err = hkdf.Expand(sha256.New, prk, "confirm-receiver", 32)
	if err != nil {
		clear(cAKey)
		return nil, nil, err
	}
	return cAKey, cBKey, nil
}

func deriveSessionKeys(kPoint, pqSecret, psk, tr []byte, pqEnabled bool) (SessionKeys, error) {
	var ikm []byte
	ikm = append(ikm, kPoint...)
	if len(pqSecret) > 0 {
		ikm = append(ikm, pqSecret...)
	}
	if len(psk) > 0 {
		ikm = append(ikm, psk...)
	}
	defer clear(ikm)

	trHash := sha256.Sum256(tr)
	prk, err := hkdf.Extract(sha256.New, ikm, trHash[:])
	if err != nil {
		return SessionKeys{}, err
	}
	defer clear(prk)

	sid, err := hkdf.Expand(sha256.New, prk, "session-id", 16)
	if err != nil {
		return SessionKeys{}, err
	}
	dk, err := hkdf.Expand(sha256.New, prk, "data-aead-key", 32)
	if err != nil {
		return SessionKeys{}, err
	}
	ck, err := hkdf.Expand(sha256.New, prk, "ctrl-aead-key", 32)
	if err != nil {
		clear(dk)
		return SessionKeys{}, err
	}

	var keys SessionKeys
	copy(keys.SessionID[:], sid)
	copy(keys.DataKey[:], dk)
	copy(keys.CtrlKey[:], ck)
	keys.PQEnabled = pqEnabled
	clear(dk)
	clear(ck)
	return keys, nil
}

func computeMAC(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// NewSenderHandshake initializes the sender's SPAKE2 state and returns pA (33 bytes).
func NewSenderHandshake(cfg HandshakeConfig) (*SenderHandshake, []byte, error) {
	w, err := deriveW(cfg.RoomID, cfg.Passphrase)
	if err != nil {
		return nil, nil, err
	}
	x, err := randomScalar()
	if err != nil {
		return nil, nil, err
	}
	// pA = x*G + w*M
	xGx, xGy := p256Curve.ScalarBaseMult(scalarBytes32(x))
	wMx, wMy := p256Curve.ScalarMult(pointMx, pointMy, scalarBytes32(w))
	pAx, pAy := p256Curve.Add(xGx, xGy, wMx, wMy)
	pA := elliptic.MarshalCompressed(p256Curve, pAx, pAy)

	return &SenderHandshake{
		cfg: cfg,
		w:   w,
		x:   x,
		pA:  pA,
	}, append([]byte(nil), pA...), nil
}

// ReceiverStart processes the sender's pA and returns (pB, ek, confirmB).
// If cfg.OptionalPQ is true, ek is the 1184-byte ML-KEM-768 encapsulation key; otherwise nil.
func NewReceiverHandshake(cfg HandshakeConfig, pA []byte) (*ReceiverHandshake, []byte, []byte, []byte, error) {
	pAx, pAy := elliptic.UnmarshalCompressed(p256Curve, pA)
	if pAx == nil || !p256Curve.IsOnCurve(pAx, pAy) {
		return nil, nil, nil, nil, ErrInvalidPeerPoint
	}

	w, err := deriveW(cfg.RoomID, cfg.Passphrase)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	y, err := randomScalar()
	if err != nil {
		return nil, nil, nil, nil, err
	}

	// pB = y*G + w*N
	yGx, yGy := p256Curve.ScalarBaseMult(scalarBytes32(y))
	wNx, wNy := p256Curve.ScalarMult(pointNx, pointNy, scalarBytes32(w))
	pBx, pBy := p256Curve.Add(yGx, yGy, wNx, wNy)
	pB := elliptic.MarshalCompressed(p256Curve, pBx, pBy)

	// K = y * (pA - w*M)
	wMx, wMy := p256Curve.ScalarMult(pointMx, pointMy, scalarBytes32(w))
	negWMy := new(big.Int).Sub(p256Curve.Params().P, wMy)
	subX, subY := p256Curve.Add(pAx, pAy, wMx, negWMy)
	if subX.Sign() == 0 && subY.Sign() == 0 {
		return nil, nil, nil, nil, ErrInvalidPeerPoint
	}
	kx, ky := p256Curve.ScalarMult(subX, subY, scalarBytes32(y))
	if kx.Sign() == 0 && ky.Sign() == 0 {
		return nil, nil, nil, nil, ErrInvalidPeerPoint
	}
	kPoint := elliptic.MarshalCompressed(p256Curve, kx, ky)

	var dk *mlkem.DecapsulationKey768
	var ek []byte
	if cfg.OptionalPQ {
		dk, err = mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("mlkem generate: %w", err)
		}
		ek = dk.EncapsulationKey().Bytes()
	}

	wBytes := scalarBytes32(w)
	tr1 := buildTranscript(cfg.RoomID, pA, pB, kPoint, wBytes, ek, nil)
	_, cBKey, err := deriveConfirmKeys(kPoint, wBytes, cfg.PSK, tr1)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer clear(cBKey)
	confirmB := computeMAC(cBKey, tr1)

	rh := &ReceiverHandshake{
		cfg:    cfg,
		w:      w,
		y:      y,
		pA:     append([]byte(nil), pA...),
		pB:     pB,
		kPoint: kPoint,
		dk:     dk,
		ek:     ek,
	}
	return rh, append([]byte(nil), pB...), append([]byte(nil), ek...), confirmB, nil
}

// Complete verifies Receiver's (pB, ek, confirmB), optionally encapsulates ML-KEM-768,
// and returns (ct, confirmA, SessionKeys).
// Enforces MaxPAKEAttempts atomically under mutex (zero TOCTOU race).
func (s *SenderHandshake) Complete(pB, ek, confirmB []byte) ([]byte, []byte, SessionKeys, error) {
	s.mu.Lock()
	if s.done {
		s.mu.Unlock()
		return nil, nil, SessionKeys{}, errors.New("pake: handshake already completed")
	}
	if s.attempts >= MaxPAKEAttempts {
		s.mu.Unlock()
		return nil, nil, SessionKeys{}, ErrMaxAttemptsExceeded
	}
	// Reserve attempt slot BEFORE releasing lock to prevent concurrent TOCTOU guessing.
	s.attempts++
	w := new(big.Int).Set(s.w)
	x := new(big.Int).Set(s.x)
	pA := append([]byte(nil), s.pA...)
	cfg := s.cfg
	s.mu.Unlock()

	if cfg.OptionalPQ && len(ek) == 0 {
		return nil, nil, SessionKeys{}, ErrPQRequired
	}

	pBx, pBy := elliptic.UnmarshalCompressed(p256Curve, pB)
	if pBx == nil || !p256Curve.IsOnCurve(pBx, pBy) {
		return nil, nil, SessionKeys{}, ErrInvalidPeerPoint
	}

	// K = x * (pB - w*N)
	wNx, wNy := p256Curve.ScalarMult(pointNx, pointNy, scalarBytes32(w))
	negWNy := new(big.Int).Sub(p256Curve.Params().P, wNy)
	subX, subY := p256Curve.Add(pBx, pBy, wNx, negWNy)
	if subX.Sign() == 0 && subY.Sign() == 0 {
		return nil, nil, SessionKeys{}, ErrInvalidPeerPoint
	}
	kx, ky := p256Curve.ScalarMult(subX, subY, scalarBytes32(x))
	if kx.Sign() == 0 && ky.Sign() == 0 {
		return nil, nil, SessionKeys{}, ErrInvalidPeerPoint
	}
	kPoint := elliptic.MarshalCompressed(p256Curve, kx, ky)

	wBytes := scalarBytes32(w)
	tr1 := buildTranscript(cfg.RoomID, pA, pB, kPoint, wBytes, ek, nil)
	_, cBKey, err := deriveConfirmKeys(kPoint, wBytes, cfg.PSK, tr1)
	if err != nil {
		return nil, nil, SessionKeys{}, err
	}
	expectedB := computeMAC(cBKey, tr1)
	clear(cBKey)
	if !hmac.Equal(confirmB, expectedB) {
		return nil, nil, SessionKeys{}, ErrKeyConfirmFailed
	}

	var ct, pqSecret []byte
	pqEnabled := len(ek) > 0
	if pqEnabled {
		encKey, err := mlkem.NewEncapsulationKey768(ek)
		if err != nil {
			return nil, nil, SessionKeys{}, fmt.Errorf("mlkem parse ek: %w", err)
		}
		pqSecret, ct = encKey.Encapsulate()
		defer clear(pqSecret)
	}

	tr2 := buildTranscript(cfg.RoomID, pA, pB, kPoint, wBytes, ek, ct)
	cAKey, _, err := deriveConfirmKeys(kPoint, wBytes, cfg.PSK, tr2)
	if err != nil {
		return nil, nil, SessionKeys{}, err
	}
	confirmA := computeMAC(cAKey, tr2)
	clear(cAKey)

	keys, err := deriveSessionKeys(kPoint, pqSecret, cfg.PSK, tr2, pqEnabled)
	if err != nil {
		return nil, nil, SessionKeys{}, err
	}

	s.mu.Lock()
	s.done = true
	s.mu.Unlock()
	return ct, confirmA, keys, nil
}

// Finish verifies Sender's (ct, confirmA), optionally decapsulates ML-KEM-768,
// and returns the synchronized SessionKeys.
func (r *ReceiverHandshake) Finish(ct, confirmA []byte) (SessionKeys, error) {
	r.mu.Lock()
	if r.done {
		r.mu.Unlock()
		return SessionKeys{}, errors.New("pake: handshake already completed")
	}
	if r.attempts >= MaxPAKEAttempts {
		r.mu.Unlock()
		return SessionKeys{}, ErrMaxAttemptsExceeded
	}
	r.attempts++
	wBytes := scalarBytes32(r.w)
	pA := append([]byte(nil), r.pA...)
	pB := append([]byte(nil), r.pB...)
	kPoint := append([]byte(nil), r.kPoint...)
	ek := append([]byte(nil), r.ek...)
	dk := r.dk
	cfg := r.cfg
	r.mu.Unlock()

	tr2 := buildTranscript(cfg.RoomID, pA, pB, kPoint, wBytes, ek, ct)
	cAKey, _, err := deriveConfirmKeys(kPoint, wBytes, cfg.PSK, tr2)
	if err != nil {
		return SessionKeys{}, err
	}
	expectedA := computeMAC(cAKey, tr2)
	clear(cAKey)
	if !hmac.Equal(confirmA, expectedA) {
		return SessionKeys{}, ErrKeyConfirmFailed
	}

	var pqSecret []byte
	pqEnabled := dk != nil
	if pqEnabled {
		if len(ct) == 0 {
			return SessionKeys{}, ErrPQRequired
		}
		var err error
		pqSecret, err = dk.Decapsulate(ct)
		if err != nil {
			return SessionKeys{}, fmt.Errorf("mlkem decapsulate: %w", err)
		}
		defer clear(pqSecret)
	}

	keys, err := deriveSessionKeys(kPoint, pqSecret, cfg.PSK, tr2, pqEnabled)
	if err != nil {
		return SessionKeys{}, err
	}

	r.mu.Lock()
	r.done = true
	r.mu.Unlock()
	return keys, nil
}
