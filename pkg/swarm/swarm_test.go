package swarm

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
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

func TestSwarm_1To5_P2PCrossSeeding_O1SenderUpload(t *testing.T) {
	srv := relay.NewServer(relay.Config{WSPath: "/ws"})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	relayURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "group_file.bin")
	payload := make([]byte, 4<<20+777) // ~4 MiB (33 chunks of 128 KiB)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	const numPeers = 5
	code, err := crypto.GenerateCode()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	var sendRes SendResult
	var sendErr error

	wg.Add(1)
	go func() {
		defer wg.Done()
		sendRes, sendErr = SendSwarm(ctx, SendOptions{
			FilePath:      srcPath,
			RelayURLs:     []string{relayURL},
			Code:          code,
			ExpectedPeers: numPeers,
			EnablePQ:      true,
			ChunkSize:     128 * 1024,
		})
	}()

	// Give sender a brief moment to connect to relay
	time.Sleep(40 * time.Millisecond)

	recvResults := make([]ReceiveResult, numPeers)
	recvErrs := make([]error, numPeers)
	for i := 0; i < numPeers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			outDir := filepath.Join(tmpDir, fmt.Sprintf("peer_%d", idx))
			recvResults[idx], recvErrs[idx] = ReceiveSwarm(ctx, ReceiveOptions{
				RelayURLs: []string{relayURL},
				Code:      code,
				OutDir:    outDir,
				EnablePQ:  true,
			})
		}(i)
	}
	wg.Wait()

	if sendErr != nil {
		t.Fatalf("SendSwarm failed: %v", sendErr)
	}
	for i := 0; i < numPeers; i++ {
		if recvErrs[i] != nil {
			t.Fatalf("ReceiveSwarm peer %d failed: %v", i, recvErrs[i])
		}
		if recvResults[i].FileSHA256 != sendRes.FileSHA256 {
			t.Fatalf("peer %d sha256 mismatch", i)
		}
		got, err := os.ReadFile(recvResults[i].OutputPath)
		if err != nil {
			t.Fatalf("peer %d read output: %v", i, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("peer %d bytes mismatch", i)
		}
	}

	t.Logf("1-to-%d Swarm Stats: Delivered=%.2f MiB | SenderUploaded=%.2f MiB (%.2fx) | P2P Cross-Seeded=%.2f MiB (%.1f%% offload) | Elapsed=%v",
		numPeers,
		float64(sendRes.TotalDeliveredB)/(1<<20),
		float64(sendRes.SenderUploadedB)/(1<<20),
		sendRes.UploadRatio,
		float64(sendRes.P2PCrossSeededB)/(1<<20),
		sendRes.P2POffloadPercent,
		sendRes.Elapsed.Round(time.Millisecond),
	)

	// Verify genuine P2P cross-seeding happened and sender did far less than 5x!
	if sendRes.P2PCrossSeededB == 0 {
		t.Fatal("expected non-zero P2P cross-seeding between receivers")
	}
	if sendRes.UploadRatio >= 3.0 {
		t.Fatalf("expected significant sender upload reduction vs 5.0x, got %.2fx", sendRes.UploadRatio)
	}
}
