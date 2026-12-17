package crypto

import (
	"bytes"
	"testing"
)

func TestGenerateAndParseCode(t *testing.T) {
	c1, err := GenerateCode()
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	c2, err := GenerateCode()
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if c1.RoomID == c2.RoomID && c1.Passphrase == c2.Passphrase {
		t.Fatal("expected distinct random codes")
	}

	parsed, err := ParseCode(c1.String())
	if err != nil {
		t.Fatalf("ParseCode(%q): %v", c1.String(), err)
	}
	if parsed != c1 {
		t.Fatalf("parsed=%+v want=%+v", parsed, c1)
	}

	if _, err := ParseCode("badformat"); err == nil {
		t.Fatal("expected error for missing hyphen")
	}
	if _, err := ParseCode("ab-pass"); err == nil {
		t.Fatal("expected error for short roomID")
	}
}

func TestSPAKE2_HybridPQ_Roundtrip(t *testing.T) {
	for _, pq := range []bool{true, false} {
		cfg := HandshakeConfig{
			RoomID:     "k7m2p9",
			Passphrase: "amber-falcon-quartz",
			OptionalPQ: pq,
		}
		sh, pA, err := NewSenderHandshake(cfg)
		if err != nil {
			t.Fatalf("NewSenderHandshake(pq=%v): %v", pq, err)
		}
		rh, pB, ek, confirmB, err := NewReceiverHandshake(cfg, pA)
		if err != nil {
			t.Fatalf("NewReceiverHandshake(pq=%v): %v", pq, err)
		}
		ct, confirmA, sendKeys, err := sh.Complete(pB, ek, confirmB)
		if err != nil {
			t.Fatalf("Sender.Complete(pq=%v): %v", pq, err)
		}
		recvKeys, err := rh.Finish(ct, confirmA)
		if err != nil {
			t.Fatalf("Receiver.Finish(pq=%v): %v", pq, err)
		}
		if sendKeys != recvKeys {
			t.Fatalf("key mismatch (pq=%v)", pq)
		}
		if sendKeys.PQEnabled != pq {
			t.Fatalf("PQEnabled=%v want=%v", sendKeys.PQEnabled, pq)
		}
	}
}

func TestSPAKE2_WrongPassphraseAndRateLimit(t *testing.T) {
	sendCfg := HandshakeConfig{RoomID: "room42", Passphrase: "tiger-solar-delta", OptionalPQ: true}
	recvCfg := HandshakeConfig{RoomID: "room42", Passphrase: "wrong-solar-delta", OptionalPQ: true}

	sh, pA, err := NewSenderHandshake(sendCfg)
	if err != nil {
		t.Fatal(err)
	}
	_, pB, ek, confirmB, err := NewReceiverHandshake(recvCfg, pA)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < MaxPAKEAttempts; i++ {
		if _, _, _, err := sh.Complete(pB, ek, confirmB); err != ErrKeyConfirmFailed {
			t.Fatalf("attempt %d: got %v want ErrKeyConfirmFailed", i, err)
		}
	}
	if _, _, _, err := sh.Complete(pB, ek, confirmB); err != ErrMaxAttemptsExceeded {
		t.Fatalf("expected ErrMaxAttemptsExceeded after %d tries, got %v", MaxPAKEAttempts, err)
	}
}

func TestSPAKE2_RejectsPQDowngrade(t *testing.T) {
	sendCfg := HandshakeConfig{RoomID: "room99", Passphrase: "coral-ridge-maple", OptionalPQ: true}
	recvCfg := HandshakeConfig{RoomID: "room99", Passphrase: "coral-ridge-maple", OptionalPQ: false}

	sh, pA, err := NewSenderHandshake(sendCfg)
	if err != nil {
		t.Fatal(err)
	}
	_, pB, ek, confirmB, err := NewReceiverHandshake(recvCfg, pA)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := sh.Complete(pB, ek, confirmB); err != ErrPQRequired {
		t.Fatalf("expected ErrPQRequired, got %v", err)
	}
}

func TestAEAD_RoundtripAndTamper(t *testing.T) {
	var key [32]byte
	var sid [16]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	for i := range sid {
		sid[i] = byte(i + 10)
	}
	c, err := NewAEADCipher(key, sid)
	if err != nil {
		t.Fatal(err)
	}
	pt := []byte("hello croc-v2 encrypted chunk payload")
	ct := c.Seal(1, 42, []byte("chunk"), pt)

	got, err := c.Open(1, 42, []byte("chunk"), ct)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("got %q want %q", got, pt)
	}

	// Wrong sequence number must fail AAD/nonce check
	if _, err := c.Open(1, 43, []byte("chunk"), ct); err == nil {
		t.Fatal("expected failure on wrong seq")
	}
	// Bit flip must fail authentication
	ct[0] ^= 0xff
	if _, err := c.Open(1, 42, []byte("chunk"), ct); err == nil {
		t.Fatal("expected failure on tampered ciphertext")
	}
}
