# croc-v2

A clean, zero-dependency Go implementation of **resilient multi-relay E2EE file transfer** inspired by `schollz/croc`.

## What It Solves (and What It Intentionally Leaves Out)

1. **Automatic Mid-Transfer Failover & Tail-Latency Hedging (`pkg/transfer`)**
   - Streams fixed `256 KiB` encrypted chunks across $M \ge 2$ relays simultaneously over standard WebSocket connections.
   - Tracks real end-to-end RTT and wall-clock throughput per relay.
   - If a relay crashes (`SIGKILL`) or silently blackholes traffic (`iptables DROP`), in-flight chunks are automatically re-dispatched (hedged) onto healthy relays with zero manual intervention.
   - **No Reed-Solomon FEC over TCP:** TCP already retransmits lost packets; chunk-level hedging avoids redundant bandwidth overhead while still surviving relay failures.
2. **Decoupled Short Code + RFC 9382 SPAKE2 + Optional ML-KEM-768 (`pkg/crypto`)**
   - Transfer code format: `<roomID>-<word1>-<word2>-<word3>` (e.g. `k7m2p9-amber-falcon-quartz`).
   - Relays only see the public `roomID` (completely independent of the passphrase — zero offline dictionary oracles on relays).
   - Mutual authentication via **RFC 9382 SPAKE2 (P-256)** with a strict 4-attempt online limit, optionally combined with **FIPS 203 ML-KEM-768** (Go 1.27 stdlib `crypto/mlkem`) for post-quantum HNDL confidentiality (and optional `--psk` for active PQ authentication).
   - Per-chunk and per-control-frame **AES-256-GCM** with deterministic direction+sequence nonces and strict AAD.
3. **Resumable, Constant-RAM Streaming**
   - Receiver writes verified chunks directly to `<file>.crocpart` using `WriteAt` (constant RAM regardless of file size) and persists a chunk bitset in `<file>.crocresume`.
   - On reconnect, sender automatically skips already-verified chunks.
   - Atomic rename + full-file SHA-256 verification before sending `MsgDone`.
4. **Real Reverse-Proxy Deployment (`deploy/`)**
   - Instead of faking NGINX in Go or using fixed 529B cells (which hurt speed and make DPI detection easier), the relay is a standard HTTP/WebSocket server designed to sit behind a **real NGINX or Caddy** reverse proxy (`deploy/nginx.conf`, `deploy/Caddyfile`) on port `443`.

---

## Quick Start

### 1. Run the Built-in 3-Relay Failover Demo
```bash
go run ./cmd/croc-v2 demo --size-mb 10
```
Starts 3 local relays, transfers a 10 MiB file with SPAKE2 + ML-KEM-768 E2EE, kills Relay #1 at 33%, and completes automatically via Relays #2 and #3 with SHA-256 verification.

### 2. Run Relays + Send / Receive Manually
```bash
# Terminal 1–3: Start 3 relays
croc-v2 relay --listen 127.0.0.1:9101
croc-v2 relay --listen 127.0.0.1:9102
croc-v2 relay --listen 127.0.0.1:9103

# Terminal 4: Send a file
croc-v2 send ./myfile.zip

# Terminal 5: Receive using the printed code
croc-v2 receive <roomID>-<word1>-<word2>-<word3>
```

### 3. Run Tests (with Race Detector)
```bash
go test -v -race ./...
```

---

## Project Layout

```text
croc-v2/
├── cmd/croc-v2/main.go       # CLI: send, receive, relay, demo, version
├── pkg/
│   ├── crypto/               # Code parser, RFC 9382 SPAKE2 + ML-KEM-768, AES-256-GCM
│   ├── ws/                   # Thread-safe RFC 6455 WebSocket (pure Go stdlib)
│   ├── relay/                # Memory-bounded multi-room WebSocket relay
│   └── transfer/             # Multi-relay pool, hedged chunk scheduler, resumable receiver
└── deploy/
    ├── nginx.conf            # Real NGINX TLS 1.3 + HTTP/2 cover site + WebSocket upgrade
    └── Caddyfile             # Real Caddy auto-HTTPS + WebSocket upgrade
```
