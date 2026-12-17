package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nguyenlean17/croc-v2/pkg/crypto"
	"github.com/nguyenlean17/croc-v2/pkg/relay"
	"github.com/nguyenlean17/croc-v2/pkg/transfer"
)

const (
	Version       = "0.1.0"
	defaultRelays = "ws://127.0.0.1:9101/ws,ws://127.0.0.1:9102/ws,ws://127.0.0.1:9103/ws"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 1 {
		printUsage()
		return errors.New("missing subcommand")
	}
	switch args[0] {
	case "send":
		return runSend(args[1:])
	case "recv", "receive":
		return runReceive(args[1:])
	case "relay":
		return runRelay(args[1:])
	case "demo":
		return runDemo(args[1:])
	case "version":
		fmt.Printf("croc-v2 v%s (SPAKE2-P256 + ML-KEM-768 + Multi-Relay WebSocket Failover)\n", Version)
		return nil
	default:
		printUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage() {
	fmt.Println("croc-v2 — Resilient Multi-Relay E2EE File Transfer")
	fmt.Println("\nUsage:")
	fmt.Println("  croc-v2 send [flags] <file>       Send a file across multiple relays")
	fmt.Println("  croc-v2 receive [flags] <code>    Receive a file (with automatic resume)")
	fmt.Println("  croc-v2 relay [flags]             Run a lightweight WebSocket relay (put behind NGINX/Caddy)")
	fmt.Println("  croc-v2 demo [--size-mb 10]       Run self-contained 3-relay mid-transfer kill failover demo")
	fmt.Println("  croc-v2 version")
}

func resolveRelays(flagVal string) []string {
	if strings.TrimSpace(flagVal) == "" {
		flagVal = os.Getenv("CROC_RELAYS")
	}
	if strings.TrimSpace(flagVal) == "" {
		flagVal = defaultRelays
	}
	var out []string
	for _, p := range strings.Split(flagVal, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func runSend(args []string) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	relaysFlag := fs.String("relays", "", "Comma-separated relay ws:// or wss:// URLs (or CROC_RELAYS env)")
	codeFlag := fs.String("code", "", "Optional custom code (<roomID>-<passphrase>); auto-generated if empty")
	pqFlag := fs.Bool("pq", true, "Enable hybrid ML-KEM-768 post-quantum key exchange")
	pskFlag := fs.String("psk", "", "Optional pre-shared key for active post-quantum authentication")
	chunkKB := fs.Int("chunk-kb", 256, "Chunk size in KiB")
	window := fs.Int("window", 16, "Sliding window size (in-flight chunks)")
	timeout := fs.Duration("timeout", 60*time.Second, "Idle timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("missing file path")
	}

	var code crypto.TransferCode
	var err error
	if strings.TrimSpace(*codeFlag) == "" {
		code, err = crypto.GenerateCode()
	} else {
		code, err = crypto.ParseCode(*codeFlag)
	}
	if err != nil {
		return err
	}

	relays := resolveRelays(*relaysFlag)
	fmt.Printf("[+] Code: %s\n", code.String())
	fmt.Printf("[+] On receiver run:\n    croc-v2 receive %s\n", code.String())
	fmt.Printf("[*] Relays (%d): %s\n", len(relays), strings.Join(relays, ", "))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	res, err := transfer.Send(ctx, transfer.SendOptions{
		FilePath:    fs.Arg(0),
		RelayURLs:   relays,
		Code:        code,
		EnablePQ:    *pqFlag,
		PSK:         []byte(*pskFlag),
		ChunkSize:   *chunkKB * 1024,
		WindowSize:  *window,
		IdleTimeout: *timeout,
		OnProgress: func(acked, total uint32, alive int) {
			pct := 100.0
			if total > 0 {
				pct = float64(acked) * 100.0 / float64(total)
			}
			fmt.Printf("\r[*] Sending: %d/%d chunks (%.1f%%) | alive relays: %d   ", acked, total, pct, alive)
		},
	})
	fmt.Println()
	if err != nil {
		return err
	}

	mbps := float64(res.FileSize*8) / (res.Elapsed.Seconds() * 1e6)
	fmt.Printf("[+] Sent %s (%d bytes) in %v (%.2f Mbps) | PQ=%v | Hedged=%d | Resumed=%d\n",
		res.FileName, res.FileSize, res.Elapsed.Round(time.Millisecond), mbps, res.PQEnabled, res.HedgedChunks, res.SkippedResume)
	fmt.Printf("[+] SHA-256 verified by receiver: %s\n", res.FileSHA256)
	return nil
}

func runReceive(args []string) error {
	fs := flag.NewFlagSet("receive", flag.ContinueOnError)
	relaysFlag := fs.String("relays", "", "Comma-separated relay ws:// or wss:// URLs (or CROC_RELAYS env)")
	outDir := fs.String("out", ".", "Output directory")
	overwrite := fs.Bool("overwrite", false, "Overwrite existing file")
	pqFlag := fs.Bool("pq", true, "Enable hybrid ML-KEM-768 post-quantum key exchange")
	pskFlag := fs.String("psk", "", "Optional pre-shared key for active post-quantum authentication")
	timeout := fs.Duration("timeout", 60*time.Second, "Idle timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("missing transfer code")
	}

	code, err := crypto.ParseCode(fs.Arg(0))
	if err != nil {
		return err
	}
	relays := resolveRelays(*relaysFlag)
	fmt.Printf("[*] Joining room %s via %d relay(s)...\n", code.RoomID, len(relays))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	res, err := transfer.Receive(ctx, transfer.ReceiveOptions{
		RelayURLs:   relays,
		Code:        code,
		OutDir:      *outDir,
		Overwrite:   *overwrite,
		EnablePQ:    *pqFlag,
		PSK:         []byte(*pskFlag),
		IdleTimeout: *timeout,
		OnProgress: func(got, total uint32, alive int) {
			pct := 100.0
			if total > 0 {
				pct = float64(got) * 100.0 / float64(total)
			}
			fmt.Printf("\r[*] Receiving: %d/%d chunks (%.1f%%) | alive relays: %d   ", got, total, pct, alive)
		},
	})
	fmt.Println()
	if err != nil {
		return err
	}

	mbps := float64(res.FileSize*8) / (res.Elapsed.Seconds() * 1e6)
	fmt.Printf("[+] Received %s (%d bytes) in %v (%.2f Mbps) | PQ=%v | Resumed=%d\n",
		res.OutputPath, res.FileSize, res.Elapsed.Round(time.Millisecond), mbps, res.PQEnabled, res.ResumedChunks)
	fmt.Printf("[+] SHA-256 verified: %s\n", res.FileSHA256)
	return nil
}

func runRelay(args []string) error {
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:9101", "HTTP listen address (put behind NGINX/Caddy for TLS 1.3)")
	wsPath := fs.String("path", "/ws", "WebSocket endpoint path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	srv := relay.NewServer(relay.Config{WSPath: *wsPath})
	defer srv.Close()

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(sCtx)
		_ = srv.Close()
	}()

	fmt.Printf("[+] croc-v2 relay listening on http://%s%s (healthz: /healthz)\n", *listen, *wsPath)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func runDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	sizeMB := fs.Int("size-mb", 10, "Demo payload size in MiB")
	if err := fs.Parse(args); err != nil {
		return err
	}

	fmt.Println("=== croc-v2 Live 3-Relay Mid-Transfer Failover Demo ===")
	relays := make([]*relay.Server, 3)
	httpSrvs := make([]*httptest.Server, 3)
	urls := make([]string, 3)
	for i := 0; i < 3; i++ {
		relays[i] = relay.NewServer(relay.Config{WSPath: "/ws"})
		httpSrvs[i] = httptest.NewServer(relays[i].Handler())
		urls[i] = "ws" + strings.TrimPrefix(httpSrvs[i].URL, "http") + "/ws"
		defer relays[i].Close()
		defer httpSrvs[i].Close()
	}
	fmt.Printf("[1] Started 3 independent WebSocket relays\n")

	tmpDir, err := os.MkdirTemp("", "croc-v2-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	srcPath := filepath.Join(tmpDir, fmt.Sprintf("demo_%dMB.bin", *sizeMB))
	payload := make([]byte, (*sizeMB)<<20)
	if _, err := rand.Read(payload); err != nil {
		return err
	}
	if err := os.WriteFile(srcPath, payload, 0o644); err != nil {
		return err
	}
	outDir := filepath.Join(tmpDir, "received")

	code, err := crypto.GenerateCode()
	if err != nil {
		return err
	}
	fmt.Printf("[2] Generated decoupled code: %s (RoomID=%s, SPAKE2-P256 + ML-KEM-768)\n", code.String(), code.RoomID)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var killOnce sync.Once
	var wg sync.WaitGroup
	var sendRes transfer.SendResult
	var recvRes transfer.ReceiveResult
	var sendErr, recvErr error

	wg.Add(2)
	go func() {
		defer wg.Done()
		sendRes, sendErr = transfer.Send(ctx, transfer.SendOptions{
			FilePath:   srcPath,
			RelayURLs:  urls,
			Code:       code,
			EnablePQ:   true,
			ChunkSize:  256 * 1024,
			WindowSize: 12,
			HedgeAfter: 300 * time.Millisecond,
			OnProgress: func(acked, total uint32, alive int) {
				if acked >= total/3 {
					killOnce.Do(func() {
						fmt.Printf("\n[!] SIMULATING CRASH: Killing Relay #1 at %d/%d chunks!\n", acked, total)
						_ = relays[0].Close()
						httpSrvs[0].CloseClientConnections()
					})
				}
			},
		})
	}()
	go func() {
		defer wg.Done()
		recvRes, recvErr = transfer.Receive(ctx, transfer.ReceiveOptions{
			RelayURLs: urls,
			Code:      code,
			OutDir:    outDir,
			EnablePQ:  true,
		})
	}()
	wg.Wait()

	if sendErr != nil {
		return fmt.Errorf("send failed: %w", sendErr)
	}
	if recvErr != nil {
		return fmt.Errorf("receive failed: %w", recvErr)
	}

	mbps := float64(recvRes.FileSize*8) / (recvRes.Elapsed.Seconds() * 1e6)
	fmt.Printf("[3] SUCCESS! Transfer survived Relay #1 crash with ZERO manual intervention.\n")
	fmt.Printf("    Size: %d MiB | Time: %v | Speed: %.2f Mbps | Hedged chunks: %d | PQ: %v\n",
		*sizeMB, recvRes.Elapsed.Round(time.Millisecond), mbps, sendRes.HedgedChunks, recvRes.PQEnabled)
	fmt.Printf("    SHA-256 Match: %v (%s)\n", sendRes.FileSHA256 == recvRes.FileSHA256, recvRes.FileSHA256[:16]+"...")
	return nil
}
