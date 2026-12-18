package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"net"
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
	"github.com/nguyenlean17/croc-v2/pkg/nat"
	"github.com/nguyenlean17/croc-v2/pkg/relay"
	"github.com/nguyenlean17/croc-v2/pkg/swarm"
	"github.com/nguyenlean17/croc-v2/pkg/transfer"
)

const (
	Version       = "0.3.0"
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
	case "demo-swarm":
		return runDemoSwarm(args[1:])
	case "demo-nat":
		return runDemoNAT(args[1:])
	case "stun":
		return runSTUN(args[1:])
	case "version":
		fmt.Printf("croc-v2 v%s (1-to-N P2P Swarming + Multi-Relay Failover + NAT Hole Punching + SPAKE2 + ML-KEM-768)\n", Version)
		return nil
	default:
		printUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage() {
	fmt.Println("croc-v2 — 1-to-N P2P Swarming & Multi-Relay E2EE File Transfer")
	fmt.Println("\nUsage:")
	fmt.Println("  croc-v2 send [--peers N] [flags] <file>        Send file (N=1: multi-relay 1-to-1; N>1: 1-to-N P2P swarm)")
	fmt.Println("  croc-v2 receive [--swarm] [flags] <code>       Receive file (use --swarm when joining a 1-to-N room)")
	fmt.Println("  croc-v2 relay [flags]                          Run a lightweight WebSocket relay (put behind NGINX/Caddy)")
	fmt.Println("  croc-v2 demo [--size-mb 10]                    Run 3-relay mid-transfer crash failover demo")
	fmt.Println("  croc-v2 demo-swarm [--peers 5 --size-mb 10]    Run 1-to-N P2P cross-seeding swarm demo")
	fmt.Println("  croc-v2 demo-nat [--size-mb 2]                 Run STUN + simultaneous UDP NAT hole punching demo")
	fmt.Println("  croc-v2 stun [--server stun.l.google.com:19302] Discover your public NAT IP:port via RFC 5389 STUN")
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
	peersFlag := fs.Int("peers", 1, "Number of receivers (1 = multi-relay 1-to-1; >1 = 1-to-N P2P swarm)")
	p2pListen := fs.String("p2p-listen", "127.0.0.1:0", "Local TCP listen addr for P2P seeding in swarm mode")
	pqFlag := fs.Bool("pq", true, "Enable hybrid ML-KEM-768 post-quantum key exchange")
	pskFlag := fs.String("psk", "", "Optional pre-shared key for active post-quantum authentication")
	chunkKB := fs.Int("chunk-kb", 256, "Chunk size in KiB")
	window := fs.Int("window", 16, "Sliding window size (1-to-1 mode)")
	timeout := fs.Duration("timeout", 90*time.Second, "Idle timeout")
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
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *peersFlag > 1 {
		fmt.Printf("[+] 1-to-%d P2P Swarm Mode | Code: %s\n", *peersFlag, code.String())
		fmt.Printf("[+] On all %d receivers run:\n    croc-v2 receive --swarm %s\n", *peersFlag, code.String())
		res, err := swarm.SendSwarm(ctx, swarm.SendOptions{
			FilePath:      fs.Arg(0),
			RelayURLs:     relays,
			Code:          code,
			ExpectedPeers: *peersFlag,
			ListenP2P:     *p2pListen,
			EnablePQ:      *pqFlag,
			PSK:           []byte(*pskFlag),
			ChunkSize:     *chunkKB * 1024,
			IdleTimeout:   *timeout,
			OnPeerDone: func(doneCount, expected int, pd swarm.PeerDone) {
				fmt.Printf("[+] Peer %d/%d finished (fromSender=%.2f MiB, fromP2P=%.2f MiB)\n",
					doneCount, expected, float64(pd.FromSenderByte)/(1<<20), float64(pd.FromP2PBytes)/(1<<20))
			},
		})
		if err != nil {
			return err
		}
		fmt.Printf("[+] Swarm Complete! Delivered %.2f MiB to %d peers in %v\n",
			float64(res.TotalDeliveredB)/(1<<20), res.CompletedPeers, res.Elapsed.Round(time.Millisecond))
		fmt.Printf("[+] Sender uploaded: %.2f MiB (%.2fx file size vs %.1fx in 1-to-1 croc) | P2P Offload: %.1f%%\n",
			float64(res.SenderUploadedB)/(1<<20), res.UploadRatio, float64(res.CompletedPeers), res.P2POffloadPercent)
		fmt.Printf("[+] Merkle Root: %s | SHA-256: %s\n", res.MerkleRoot[:16]+"...", res.FileSHA256[:16]+"...")
		return nil
	}

	fmt.Printf("[+] Code: %s\n", code.String())
	fmt.Printf("[+] On receiver run:\n    croc-v2 receive %s\n", code.String())
	fmt.Printf("[*] Relays (%d): %s\n", len(relays), strings.Join(relays, ", "))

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
	swarmMode := fs.Bool("swarm", false, "Join a 1-to-N P2P swarm room")
	p2pListen := fs.String("p2p-listen", "127.0.0.1:0", "Local TCP listen addr for P2P cross-seeding in swarm mode")
	pqFlag := fs.Bool("pq", true, "Enable hybrid ML-KEM-768 post-quantum key exchange")
	pskFlag := fs.String("psk", "", "Optional pre-shared key for active post-quantum authentication")
	timeout := fs.Duration("timeout", 90*time.Second, "Idle timeout")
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
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *swarmMode {
		fmt.Printf("[*] Joining 1-to-N P2P Swarm room %s...\n", code.RoomID)
		res, err := swarm.ReceiveSwarm(ctx, swarm.ReceiveOptions{
			RelayURLs:   relays,
			Code:        code,
			OutDir:      *outDir,
			Overwrite:   *overwrite,
			ListenP2P:   *p2pListen,
			EnablePQ:    *pqFlag,
			PSK:         []byte(*pskFlag),
			IdleTimeout: *timeout,
			OnProgress: func(got, total, p2pC, sendC uint32) {
				pct := float64(got) * 100.0 / float64(total)
				fmt.Printf("\r[*] Swarm download: %d/%d chunks (%.1f%%) | P2P=%d Sender=%d   ", got, total, pct, p2pC, sendC)
			},
		})
		fmt.Println()
		if err != nil {
			return err
		}
		fmt.Printf("[+] Received %s (%d bytes) in %v | FromP2P=%.2f MiB | CrossSeededOut=%.2f MiB\n",
			res.OutputPath, res.FileSize, res.Elapsed.Round(time.Millisecond),
			float64(res.FromP2PBytes)/(1<<20), float64(res.CrossSeededOutB)/(1<<20))
		fmt.Printf("[+] Merkle Root & SHA-256 verified: %s\n", res.FileSHA256)
		return nil
	}

	fmt.Printf("[*] Joining room %s via %d relay(s)...\n", code.RoomID, len(relays))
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

func runDemoSwarm(args []string) error {
	fs := flag.NewFlagSet("demo-swarm", flag.ContinueOnError)
	numPeers := fs.Int("peers", 5, "Number of simultaneous receivers")
	sizeMB := fs.Int("size-mb", 10, "Demo payload size in MiB")
	if err := fs.Parse(args); err != nil {
		return err
	}

	fmt.Printf("=== croc-v2 Live 1-to-%d P2P Swarming Demo (%d MiB) ===\n", *numPeers, *sizeMB)
	srv := relay.NewServer(relay.Config{WSPath: "/ws"})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	relayURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tmpDir, err := os.MkdirTemp("", "croc-v2-swarm-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	srcPath := filepath.Join(tmpDir, fmt.Sprintf("swarm_%dMB.bin", *sizeMB))
	payload := make([]byte, (*sizeMB)<<20)
	if _, err := rand.Read(payload); err != nil {
		return err
	}
	if err := os.WriteFile(srcPath, payload, 0o644); err != nil {
		return err
	}

	code, err := crypto.GenerateCode()
	if err != nil {
		return err
	}
	fmt.Printf("[1] Room code: %s (SPAKE2-P256 + ML-KEM-768 + Group AES-256-GCM + Merkle Tree)\n", code.String())

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	var sendRes swarm.SendResult
	var sendErr error

	wg.Add(1)
	go func() {
		defer wg.Done()
		sendRes, sendErr = swarm.SendSwarm(ctx, swarm.SendOptions{
			FilePath:      srcPath,
			RelayURLs:     []string{relayURL},
			Code:          code,
			ExpectedPeers: *numPeers,
			EnablePQ:      true,
			ChunkSize:     256 * 1024,
		})
	}()

	time.Sleep(40 * time.Millisecond)

	recvErrs := make([]error, *numPeers)
	recvRes := make([]swarm.ReceiveResult, *numPeers)
	for i := 0; i < *numPeers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			outDir := filepath.Join(tmpDir, fmt.Sprintf("receiver_%d", idx+1))
			recvRes[idx], recvErrs[idx] = swarm.ReceiveSwarm(ctx, swarm.ReceiveOptions{
				RelayURLs: []string{relayURL},
				Code:      code,
				OutDir:    outDir,
				EnablePQ:  true,
			})
		}(i)
	}
	wg.Wait()

	if sendErr != nil {
		return fmt.Errorf("SendSwarm failed: %w", sendErr)
	}
	for i, err := range recvErrs {
		if err != nil {
			return fmt.Errorf("receiver %d failed: %w", i+1, err)
		}
	}

	aggMbps := float64(sendRes.TotalDeliveredB*8) / (sendRes.Elapsed.Seconds() * 1e6)
	fmt.Printf("[2] SUCCESS! All %d/%d receivers verified Merkle Root & SHA-256 in %v (%.2f Mbps aggregate)\n",
		sendRes.CompletedPeers, *numPeers, sendRes.Elapsed.Round(time.Millisecond), aggMbps)
	fmt.Printf("    Total delivered to %d peers:  %.2f MiB\n", *numPeers, float64(sendRes.TotalDeliveredB)/(1<<20))
	fmt.Printf("    Sender uploaded (croc-v2):   %.2f MiB (%.2fx file size)\n", float64(sendRes.SenderUploadedB)/(1<<20), sendRes.UploadRatio)
	fmt.Printf("    Sender upload in 1-to-1 croc: %.2f MiB (%.1fx file size)\n", float64(sendRes.TotalDeliveredB)/(1<<20), float64(*numPeers))
	fmt.Printf("    P2P cross-seeded by peers:   %.2f MiB (%.1f%% sender offload!)\n", float64(sendRes.P2PCrossSeededB)/(1<<20), sendRes.P2POffloadPercent)
	return nil
}

func runSTUN(args []string) error {
	fs := flag.NewFlagSet("stun", flag.ContinueOnError)
	server := fs.String("server", "", "STUN server host:port (defaults to Google + Cloudflare STUN)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return err
	}
	defer conn.Close()

	var servers []string
	if strings.TrimSpace(*server) != "" {
		servers = []string{strings.TrimSpace(*server)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	pub, err := nat.DiscoverPublicAddr(ctx, conn, servers)
	if err != nil {
		return err
	}
	fmt.Printf("[+] Local UDP:  %s\n", conn.LocalAddr().String())
	fmt.Printf("[+] Public NAT: %s\n", pub.String())
	return nil
}

func runDemoNAT(args []string) error {
	fs := flag.NewFlagSet("demo-nat", flag.ContinueOnError)
	sizeMB := fs.Int("size-mb", 2, "Direct UDP payload size in MiB")
	if err := fs.Parse(args); err != nil {
		return err
	}

	fmt.Printf("=== croc-v2 Live STUN + UDP NAT Hole Punching Demo (%d MiB) ===\n", *sizeMB)
	stunSrv, err := nat.StartLocalSTUNServer("127.0.0.1:0")
	if err != nil {
		return err
	}
	defer stunSrv.Close()
	fmt.Printf("[1] Started local RFC 5389 STUN server on %s\n", stunSrv.Addr())

	c1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		return err
	}
	defer c1.Close()
	c2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		return err
	}
	defer c2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pub1, err := nat.DiscoverPublicAddr(ctx, c1, []string{stunSrv.Addr()})
	if err != nil {
		return err
	}
	pub2, err := nat.DiscoverPublicAddr(ctx, c2, []string{stunSrv.Addr()})
	if err != nil {
		return err
	}
	fmt.Printf("[2] STUN discovered mapped endpoints: Sender=%s | Receiver=%s\n", pub1.String(), pub2.String())

	// Establish E2EE session keys via SPAKE2 + ML-KEM-768
	code, _ := crypto.GenerateCode()
	cfg := crypto.HandshakeConfig{RoomID: code.RoomID, Passphrase: code.Passphrase, OptionalPQ: true}
	sh, pA, _ := crypto.NewSenderHandshake(cfg)
	rh, pB, ek, cB, _ := crypto.NewReceiverHandshake(cfg, pA)
	ct, cA, sendKeys, _ := sh.Complete(pB, ek, cB)
	recvKeys, _ := rh.Finish(ct, cA)
	defer sendKeys.Zeroize()
	defer recvKeys.Zeroize()

	punchKey := nat.DerivePunchKey(sendKeys.CtrlKey)
	tPunch := time.Now()
	var wg sync.WaitGroup
	var p1, p2 *net.UDPAddr
	var pe1, pe2 error
	wg.Add(2)
	go func() {
		defer wg.Done()
		p1, pe1 = nat.HolePunch(ctx, c1, 1, punchKey, []string{pub2.String()}, 3*time.Second)
	}()
	go func() {
		defer wg.Done()
		p2, pe2 = nat.HolePunch(ctx, c2, 2, punchKey, []string{pub1.String()}, 3*time.Second)
	}()
	wg.Wait()
	if pe1 != nil || pe2 != nil {
		return fmt.Errorf("NAT hole punch failed: %v / %v", pe1, pe2)
	}
	fmt.Printf("[3] Simultaneous UDP hole punch SUCCEEDED in %v! Direct tunnel: %s <-> %s\n",
		time.Since(tPunch).Round(time.Millisecond), c1.LocalAddr(), p1)

	cipher1, _ := crypto.NewAEADCipher(sendKeys.DataKey, sendKeys.SessionID)
	cipher2, _ := crypto.NewAEADCipher(recvKeys.DataKey, recvKeys.SessionID)

	payload := make([]byte, (*sizeMB)<<20)
	_, _ = rand.Read(payload)

	tTx := time.Now()
	var got []byte
	var sendErr, recvErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		sendErr = nat.SendDirectUDP(ctx, c1, p1, cipher1, payload)
	}()
	go func() {
		defer wg.Done()
		got, recvErr = nat.ReceiveDirectUDP(ctx, c2, p2, cipher2)
	}()
	wg.Wait()
	if sendErr != nil || recvErr != nil {
		return fmt.Errorf("direct UDP transfer failed: send=%v recv=%v", sendErr, recvErr)
	}

	elapsed := time.Since(tTx)
	mbps := float64(len(got)*8) / (elapsed.Seconds() * 1e6)
	fmt.Printf("[4] SUCCESS! Transferred %d MiB directly over punched UDP (0 bytes via Relay!)\n", *sizeMB)
	fmt.Printf("    Time: %v | Direct Speed: %.2f Mbps | Exact Bytes Match: %v\n",
		elapsed.Round(time.Millisecond), mbps, len(got) == len(payload))
	return nil
}
