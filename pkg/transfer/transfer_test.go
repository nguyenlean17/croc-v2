package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nguyenlean17/croc-v2/pkg/crypto"
	"github.com/nguyenlean17/croc-v2/pkg/relay"
)

func startTestRelays(t *testing.T, n int) ([]*relay.Server, []*httptest.Server, []string) {
	t.Helper()
	relays := make([]*relay.Server, n)
	servers := make([]*httptest.Server, n)
	urls := make([]string, n)
	for i := 0; i < n; i++ {
		relays[i] = relay.NewServer(relay.Config{WSPath: "/ws"})
		servers[i] = httptest.NewServer(relays[i].Handler())
		urls[i] = "ws" + strings.TrimPrefix(servers[i].URL, "http") + "/ws"
	}
	t.Cleanup(func() {
		for i := 0; i < n; i++ {
			_ = relays[i].Close()
			servers[i].Close()
		}
	})
	return relays, servers, urls
}

func TestEndToEnd_MultiRelay_MidTransferRelayKillFailover(t *testing.T) {
	relays, servers, urls := startTestRelays(t, 3)

	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "payload.bin")
	payload := make([]byte, 4<<20+12345) // ~4 MiB
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(tmpDir, "out")

	code, err := crypto.GenerateCode()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var killOnce sync.Once
	var wg sync.WaitGroup
	var sendRes SendResult
	var recvRes ReceiveResult
	var sendErr, recvErr error

	wg.Add(2)
	go func() {
		defer wg.Done()
		sendRes, sendErr = Send(ctx, SendOptions{
			FilePath:   srcPath,
			RelayURLs:  urls,
			Code:       code,
			EnablePQ:   true,
			ChunkSize:  128 * 1024,
			WindowSize: 8,
			HedgeAfter: 300 * time.Millisecond,
			OnProgress: func(acked, total uint32, _ int) {
				if acked >= total/4 {
					killOnce.Do(func() {
						// Kill Relay #0 abruptly mid-transfer!
						_ = relays[0].Close()
						servers[0].CloseClientConnections()
					})
				}
			},
		})
	}()

	go func() {
		defer wg.Done()
		recvRes, recvErr = Receive(ctx, ReceiveOptions{
			RelayURLs: urls,
			Code:      code,
			OutDir:    outDir,
			EnablePQ:  true,
		})
	}()
	wg.Wait()

	if sendErr != nil {
		t.Fatalf("Send failed after relay kill: %v", sendErr)
	}
	if recvErr != nil {
		t.Fatalf("Receive failed after relay kill: %v", recvErr)
	}
	if sendRes.FileSHA256 != recvRes.FileSHA256 {
		t.Fatalf("hash mismatch: send=%s recv=%s", sendRes.FileSHA256, recvRes.FileSHA256)
	}
	got, err := os.ReadFile(recvRes.OutputPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("received payload does not match original")
	}
}

func TestEndToEnd_ResumeAfterInterruption(t *testing.T) {
	_, _, urls := startTestRelays(t, 2)

	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "resume_test.bin")
	payload := make([]byte, 2<<20) // 2 MiB (32 chunks of 64 KiB)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(tmpDir, "out")

	// Pre-seed half of the file as a simulated interrupted transfer!
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(srcPath)
	h, _ := hashFileSHA256(f)
	_ = f.Close()
	chunkSize := 64 * 1024
	totalChunks := uint32(len(payload) / chunkSize)
	meta := FileMeta{
		FileName:    "resume_test.bin",
		FileSize:    int64(len(payload)),
		ChunkSize:   chunkSize,
		TotalChunks: totalChunks,
		FileSHA256:  strings.ToLower(string(hexEncode(h[:]))),
	}
	partPath := filepath.Join(outDir, "resume_test.bin.crocpart")
	resumePath := filepath.Join(outDir, "resume_test.bin.crocresume")
	partial := make([]byte, len(payload))
	copy(partial[:len(payload)/2], payload[:len(payload)/2])
	if err := os.WriteFile(partPath, partial, 0o644); err != nil {
		t.Fatal(err)
	}
	bitmap := make([]byte, (totalChunks+7)/8)
	for i := uint32(0); i < totalChunks/2; i++ {
		bitmap[i/8] |= 1 << (i % 8)
	}
	if err := saveResumeState(resumePath, meta, bitmap); err != nil {
		t.Fatal(err)
	}

	code, _ := crypto.GenerateCode()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	var sendRes SendResult
	var recvRes ReceiveResult
	var sendErr, recvErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		sendRes, sendErr = Send(ctx, SendOptions{
			FilePath:  srcPath,
			RelayURLs: urls,
			Code:      code,
			EnablePQ:  true,
			ChunkSize: chunkSize,
		})
	}()
	go func() {
		defer wg.Done()
		recvRes, recvErr = Receive(ctx, ReceiveOptions{
			RelayURLs: urls,
			Code:      code,
			OutDir:    outDir,
			EnablePQ:  true,
		})
	}()
	wg.Wait()

	if sendErr != nil || recvErr != nil {
		t.Fatalf("resume transfer failed: send=%v recv=%v", sendErr, recvErr)
	}
	if sendRes.SkippedResume != totalChunks/2 || recvRes.ResumedChunks != totalChunks/2 {
		t.Fatalf("expected %d resumed chunks, got sendSkipped=%d recvResumed=%d",
			totalChunks/2, sendRes.SkippedResume, recvRes.ResumedChunks)
	}
	got, err := os.ReadFile(recvRes.OutputPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("resumed file bytes mismatch")
	}
}

func TestSanitizeFileName(t *testing.T) {
	cases := map[string]string{
		"../../etc/passwd": "passwd",
		"CON.txt":          "_CON.txt",
		"nul":              "_nul",
		"bad:name?.bin":    "bad_name_.bin",
		"...hidden...":     "hidden",
		"":                 "received.bin",
	}
	for in, want := range cases {
		if got := SanitizeFileName(in); got != want {
			t.Errorf("SanitizeFileName(%q) = %q, want %q", in, got, want)
		}
	}
}

func hexEncode(b []byte) []byte {
	const hextable = "0123456789abcdef"
	dst := make([]byte, len(b)*2)
	for i, v := range b {
		dst[i*2] = hextable[v>>4]
		dst[i*2+1] = hextable[v&0x0f]
	}
	return dst
}
