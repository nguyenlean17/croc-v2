package nat

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/nguyenlean17/croc-v2/pkg/crypto"
)

func TestSTUN_DiscoverPublicAddr_LocalServer(t *testing.T) {
	srv, err := StartLocalSTUNServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartLocalSTUNServer: %v", err)
	}
	defer srv.Close()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pub, err := DiscoverPublicAddr(ctx, conn, []string{srv.Addr()})
	if err != nil {
		t.Fatalf("DiscoverPublicAddr: %v", err)
	}
	local := conn.LocalAddr().(*net.UDPAddr)
	if !pub.IP.Equal(local.IP) || pub.Port != local.Port {
		t.Fatalf("STUN mapped=%v want=%v", pub, local)
	}
}

func TestHolePunch_SimultaneousBidirectional_And_RejectSpoof(t *testing.T) {
	c1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()

	c2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	var ctrlKey [32]byte
	for i := range ctrlKey {
		ctrlKey[i] = byte(i + 7)
	}
	punchKey := DerivePunchKey(ctrlKey)

	// Spoofed attacker packet with wrong key must be rejected
	var wrongKey [32]byte
	spoof := makePunchPacket(punchSYN, 999, wrongKey)
	if _, _, ok := verifyPunchPacket(spoof[:], punchKey); ok {
		t.Fatal("spoofed punch packet with wrong key must be rejected")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	var addr1, addr2 *net.UDPAddr
	var err1, err2 error

	wg.Add(2)
	go func() {
		defer wg.Done()
		addr1, err1 = HolePunch(ctx, c1, 101, punchKey, []string{c2.LocalAddr().String()}, 3*time.Second)
	}()
	go func() {
		defer wg.Done()
		addr2, err2 = HolePunch(ctx, c2, 202, punchKey, []string{c1.LocalAddr().String()}, 3*time.Second)
	}()
	wg.Wait()

	if err1 != nil || err2 != nil {
		t.Fatalf("HolePunch failed: err1=%v err2=%v", err1, err2)
	}
	if addr1.String() != c2.LocalAddr().String() || addr2.String() != c1.LocalAddr().String() {
		t.Fatalf("unexpected punched endpoints: %v / %v", addr1, addr2)
	}
}

func TestDirectUDP_EndToEnd_STUN_Punch_And_EncryptedTransfer(t *testing.T) {
	stunSrv, err := StartLocalSTUNServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stunSrv.Close()

	c1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pub1, err := DiscoverPublicAddr(ctx, c1, []string{stunSrv.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	pub2, err := DiscoverPublicAddr(ctx, c2, []string{stunSrv.Addr()})
	if err != nil {
		t.Fatal(err)
	}

	var key [32]byte
	var sid [16]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(sid[:])
	punchKey := DerivePunchKey(key)

	var wg sync.WaitGroup
	var p1, p2 *net.UDPAddr
	var pe1, pe2 error
	wg.Add(2)
	go func() {
		defer wg.Done()
		p1, pe1 = HolePunch(ctx, c1, 1, punchKey, []string{pub2.String()}, 3*time.Second)
	}()
	go func() {
		defer wg.Done()
		p2, pe2 = HolePunch(ctx, c2, 2, punchKey, []string{pub1.String()}, 3*time.Second)
	}()
	wg.Wait()
	if pe1 != nil || pe2 != nil {
		t.Fatalf("punch failed: %v / %v", pe1, pe2)
	}

	cipher1, _ := crypto.NewAEADCipher(key, sid)
	cipher2, _ := crypto.NewAEADCipher(key, sid)

	payload := make([]byte, 256*1024+123) // 256 KiB direct over punched UDP
	_, _ = rand.Read(payload)

	var got []byte
	var sendErr, recvErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		sendErr = SendDirectUDP(ctx, c1, p1, cipher1, payload)
	}()
	go func() {
		defer wg.Done()
		got, recvErr = ReceiveDirectUDP(ctx, c2, p2, cipher2)
	}()
	wg.Wait()

	if sendErr != nil || recvErr != nil {
		t.Fatalf("direct UDP transfer failed: send=%v recv=%v", sendErr, recvErr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("direct UDP payload mismatch")
	}
}
