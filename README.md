# croc-v2

Công cụ truyền tệp ngang hàng mã hóa đầu-cuối (E2EE) thuần Go (0 thư viện ngoài), nâng cấp từ `schollz/croc` với hai năng lực cốt lõi: **Truyền nhóm 1-to-N P2P Swarming** và **Chuyển mạch tự động Đa Relay chịu lỗi**.

---

## Điểm cải tiến nổi bật so với `croc` gốc

1. **Truyền nhóm 1-to-N có P2P Swarming (`pkg/swarm`) — Giảm tải băng thông người gửi từ $O(N)$ xuống $O(1)$**
   - `croc` gốc chỉ hỗ trợ truyền **1-1**: gửi tệp 100 MB cho 5 người phải phát 500 MB (5 lần).
   - Với `croc-v2 send --peers 5`, người gửi chỉ cần 1 lệnh và 1 mã phòng duy nhất. Mỗi máy nhận tự xác thực với người gửi qua **RFC 9382 SPAKE2 (P-256) + FIPS 203 ML-KEM-768** để nhận khóa nhóm **AES-256-GCM** (sinh ngẫu nhiên trong RAM) cùng cây băm **SHA-256 Merkle Tree** của từng khối dữ liệu.
   - Các máy nhận tự động **chia sẻ chéo (cross-seed)** các khối đã xác thực trực tiếp với nhau qua P2P TCP theo chiến lược ưu tiên khối hiếm (*Rarest-First / P2P-First*). Băng thông người gửi giảm từ $N\times$ xuống chỉ còn **~1× kích thước tệp** (đẩy ~75–80% lưu lượng sang P2P giữa các máy nhận).
   - Mọi khối nhận từ P2P đều được đối chiếu mã băm SHA-256 với cây Merkle của người gửi — một máy nhận bị chiếm quyền không thể đầu độc dữ liệu của máy khác.

2. **Chuyển mạch tự động Đa Relay & Gửi bù khối chậm (`pkg/transfer`)**
   - Ở chế độ 1-1 (`--peers 1`), hệ thống mở song song $M \ge 2$ kết nối WebSocket tới nhiều Relay độc lập, đo RTT và tốc độ nhận ACK thực tế ở đầu cuối.
   - Nếu một Relay bị giết giữa chừng (`SIGKILL`) hoặc rơi vào hố đen (`iptables DROP`), các khối đang bay tự động được gửi bù (hedging) sang Relay khỏe mà **không ngắt phiên**, không cần chạy tay lại.

3. **Mã tách biệt `RoomID`–`Passphrase`, Resume RAM cố định & Triển khai sau NGINX/Caddy thật (`deploy/`)**
   - Mã phòng có dạng `<roomID>-<word1>-<word2>-<word3>`: Relay chỉ thấy `roomID` công khai, hoàn toàn không có thông tin để dò từ điển ngoại tuyến.
   - Ghi trực tiếp xuống `.crocpart` bằng `WriteAt` (RAM cố định kể cả tệp lớn), lưu bitset `.crocresume` để tự nối tiếp khi ngắt mạng, lọc tên tệp an toàn cho Windows/Linux (`../`, `CON`, `NUL`, `:`...).
   - Đặt Relay sau **NGINX** ([deploy/nginx.conf](deploy/nginx.conf)) hoặc **Caddy** ([deploy/Caddyfile](deploy/Caddyfile)) thật trên cổng `443` (TLS 1.3 + HTTP/2 + website tĩnh thật chống dò quét chủ động).

---

## Bắt đầu nhanh (Quick Start)

### Yêu cầu
- Go **1.25+** (khuyến nghị **Go 1.27.5** — tích hợp sẵn `crypto/mlkem`, `crypto/hkdf`, `crypto/pbkdf2`, không cần tải thư viện ngoài).

```bash
git clone https://github.com/nguyenlean17/croc-v2.git
cd croc-v2
go build -o croc-v2.exe ./cmd/croc-v2   # Windows
# go build -o croc-v2 ./cmd/croc-v2     # Linux / macOS
```

### 1. Chạy Demo trực tiếp 1-to-5 P2P Swarming (1 lệnh)
```bash
.\croc-v2.exe demo-swarm --peers 5 --size-mb 10
```
Tự khởi chạy Relay, 1 người gửi và **5 máy nhận** cùng tải tệp 10 MiB (tổng giao 50 MiB), so sánh trực tiếp dung lượng người gửi phải upload so với `croc` 1-1 và tỷ lệ chia sẻ chéo P2P.

### 2. Chạy Demo trực tiếp 3-Relay Failover khi giết Relay giữa chừng (1 lệnh)
```bash
.\croc-v2.exe demo --size-mb 10
```

### 3. Chạy truyền nhóm 1-to-N thủ công giữa nhiều máy / cửa sổ Terminal
```bash
# Terminal 1: Chạy Relay
.\croc-v2.exe relay --listen 127.0.0.1:9101

# Terminal 2: Người gửi phát cho 3 máy nhận
.\croc-v2.exe send --peers 3 --relays ws://127.0.0.1:9101/ws .\tailieu.zip
# In ra mã phòng, ví dụ: k7m2p9-amber-falcon-quartz

# Terminal 3, 4, 5: Các máy nhận tham gia cùng lúc bằng 1 mã
.\croc-v2.exe receive --swarm --relays ws://127.0.0.1:9101/ws --out .\peer1 k7m2p9-amber-falcon-quartz
.\croc-v2.exe receive --swarm --relays ws://127.0.0.1:9101/ws --out .\peer2 k7m2p9-amber-falcon-quartz
.\croc-v2.exe receive --swarm --relays ws://127.0.0.1:9101/ws --out .\peer3 k7m2p9-amber-falcon-quartz
```

### 4. Chạy bộ kiểm thử tự động
```bash
go test -v -cover ./...
```

---

## Cấu trúc dự án

```text
croc-v2/
├── cmd/croc-v2/main.go       # CLI: send, receive, relay, demo, demo-swarm, version
├── pkg/
│   ├── crypto/               # Mã phòng, RFC 9382 SPAKE2 + ML-KEM-768, AES-256-GCM, Merkle Tree
│   ├── ws/                   # WebSocket RFC 6455 ghi đồng bộ bằng mutex (thuần Go stdlib)
│   ├── relay/                # Máy chủ Relay hỗ trợ cả 1-to-1 và định tuyến nhóm 1-to-N
│   ├── transfer/             # Truyền 1-to-1 đa Relay, hedging failover, Resume (.crocpart/.crocresume)
│   └── swarm/                # Truyền nhóm 1-to-N Group E2EE + P2P TCP Cross-Seeding
└── deploy/
    ├── nginx.conf            # Cấu hình NGINX thật (TLS 1.3 + HTTP/2 + WebSocket)
    └── Caddyfile             # Cấu hình Caddy thật (tự động Let's Encrypt)
```
