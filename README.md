# croc-v2

Công cụ dòng lệnh giúp gửi tệp mã hóa đầu-cuối (E2EE) qua mạng Internet, viết bằng Go thuần (không dùng thư viện bên thứ ba), phát triển dựa trên ý tưởng của `schollz/croc`.

---

## Làm được gì hơn `croc` gốc?

1. **Gửi 1 tệp cho nhiều người cùng lúc (1-to-N)**
   - `croc` gốc chỉ gửi 1-1: muốn gửi tệp 10 MB cho 5 người thì máy gửi phải phát đi 50 MB (5 lần).
   - `croc-v2` cho phép nhiều người cùng nhận bằng **1 mã phòng duy nhất**. Tệp được chia thành từng mảnh 256 KB; ai tải xong mảnh nào sẽ **tự chia sẻ trực tiếp cho những người còn lại** trong nhóm (P2P).
   - Thực tế chạy thử với 5 người nhận (tệp 10 MB, tổng giao 50 MB): máy gửi chỉ cần tải lên **11.75 MB**, còn **38.25 MB (~76.5%)** do các máy nhận tự chuyền tay nhau.
   - Mỗi mảnh đều có mã kiểm tra SHA-256 riêng do người gửi ký nhận, nên một máy nhận bị lỗi hoặc cố tình gửi dữ liệu giả sẽ bị loại bỏ ngay.

2. **Tự đổi máy chủ trung gian khi gặp sự cố (Chế độ 1-1 đa Relay)**
   - Thay vì phụ thuộc 1 Relay duy nhất, `croc-v2` kết nối song song tới 2–3 Relay cùng lúc.
   - Nếu Relay #1 bị tắt đột ngột hoặc mất mạng giữa chừng, các mảnh đang gửi dở tự động chuyển sang Relay #2/#3 — quá trình truyền vẫn chạy tiếp tới 100% mà không cần thao tác lại.

3. **Đục lỗ NAT truyền thẳng P2P qua UDP (`pkg/nat`)**
   - `croc` gốc chỉ truyền trực tiếp khi hai máy chung Wi-Fi/LAN; cứ ra ngoài Internet là 100% phải đi vòng qua Relay.
   - `croc-v2` tích hợp sẵn **STUN (RFC 5389)** để tự tìm địa chỉ IP:port công khai và **đục lỗ UDP đồng thời có xác thực** để hai máy nối thẳng với nhau (0 byte đi qua Relay; nếu gặp Symmetric NAT khó thì tự rơi về Relay an toàn).

4. **Đi qua cổng web 443 thông thường**
   - Máy chủ Relay dùng WebSocket và được thiết kế để đặt sau **NGINX** hoặc **Caddy** thật trên cổng `443` (xem thư mục `deploy/`).
   - Mạng công ty/trường học chỉ mở cổng HTTPS `443` vẫn truyền được bình thường; truy cập trực tiếp bằng trình duyệt vào địa chỉ Relay chỉ thấy một trang web tĩnh bình thường.

5. **An toàn mật khẩu & Tiếp tục khi rớt mạng (Resume)**
   - Mã phòng có dạng `<mã-phòng>-<3-từ-bí-mật>`: Relay chỉ thấy phần `<mã-phòng>` để ghép cặp, không bao giờ biết mật khẩu hay nội dung tệp.
   - Dữ liệu được ghi thẳng xuống ổ cứng (`.crocpart`) nên không tốn RAM khi truyền tệp lớn, kèm tệp `.crocresume` để nối tiếp nếu rớt mạng toàn bộ, và kiểm tra lại SHA-256 trước khi lưu tệp hoàn chỉnh.

---

## Cài đặt & Chạy thử

Yêu cầu **Go 1.25+** (khuyến nghị Go 1.27.5). Không cần tải thêm gói ngoài.

```bash
git clone https://github.com/nguyenlean17/croc-v2.git
cd croc-v2
go build -o croc-v2.exe ./cmd/croc-v2   # Windows
# go build -o croc-v2 ./cmd/croc-v2     # Linux / macOS
```

### Chạy thử ngay bằng 1 lệnh (không cần tự mở Relay)

**1. Demo gửi nhóm 1-to-5 (tệp 10 MB, tự đo lượng dữ liệu P2P):**
```bash
.\croc-v2.exe demo-swarm --peers 5 --size-mb 10
```

**2. Demo 1-to-1 đa Relay (tự giết Relay #1 giữa chừng để kiểm tra chuyển mạch):**
```bash
.\croc-v2.exe demo --size-mb 10
```

**3. Demo đục lỗ NAT qua STUN + truyền trực tiếp UDP mã hóa (0 byte qua Relay):**
```bash
.\croc-v2.exe demo-nat --size-mb 2
# Hoặc kiểm tra IP:port NAT thật của máy bạn qua STUN công khai:
.\croc-v2.exe stun
```

### Chạy thực tế giữa nhiều cửa sổ / nhiều máy

**Gửi nhóm 1-to-N:**
```bash
# Máy chủ Relay
.\croc-v2.exe relay --listen 127.0.0.1:9101

# Máy gửi (cho 3 người nhận)
.\croc-v2.exe send --peers 3 --relays ws://127.0.0.1:9101/ws .\tailieu.zip
# Hệ thống in ra mã, ví dụ: k7m2p9-amber-falcon-quartz

# 3 máy nhận (chạy cùng lúc với mã trên)
.\croc-v2.exe receive --swarm --relays ws://127.0.0.1:9101/ws --out .\may1 k7m2p9-amber-falcon-quartz
.\croc-v2.exe receive --swarm --relays ws://127.0.0.1:9101/ws --out .\may2 k7m2p9-amber-falcon-quartz
.\croc-v2.exe receive --swarm --relays ws://127.0.0.1:9101/ws --out .\may3 k7m2p9-amber-falcon-quartz
```

**Gửi 1-to-1 qua 3 Relay song song:**
```bash
# Mở 3 Relay ở 3 cửa sổ (cổng 9101, 9102, 9103)
.\croc-v2.exe relay --listen 127.0.0.1:9101
.\croc-v2.exe relay --listen 127.0.0.1:9102
.\croc-v2.exe relay --listen 127.0.0.1:9103

# Máy gửi (mặc định tự nối 3 cổng trên, hoặc cấu hình qua biến CROC_RELAYS)
.\croc-v2.exe send .\tailieu.zip

# Máy nhận
.\croc-v2.exe receive --out .\downloads <mã-nhận-được>
```

### Chạy kiểm thử tự động
```bash
go test -v -cover ./...
```

---

## Cấu trúc mã nguồn

```text
croc-v2/
├── cmd/croc-v2/main.go   # Chương trình dòng lệnh (send, receive, relay, demo, demo-swarm)
├── pkg/
│   ├── crypto/           # Tạo mã phòng, thỏa thuận khóa từ mật khẩu, mã hóa tệp, băm kiểm tra mảnh
│   ├── ws/               # Kết nối WebSocket thuần Go chuẩn
│   ├── relay/            # Máy chủ trung gian ghép cặp 1-1 và định tuyến phòng nhóm 1-to-N
│   ├── transfer/         # Truyền 1-1 qua nhiều Relay, tự chuyển mạch khi Relay lỗi, hỗ trợ Resume
│   ├── swarm/            # Truyền nhóm 1-to-N và chia sẻ chéo trực tiếp giữa các máy nhận
│   └── nat/              # Tìm địa chỉ NAT qua STUN, đục lỗ UDP đồng thời & truyền trực tiếp UDP mã hóa
└── deploy/
    ├── nginx.conf        # Cấu hình mẫu chạy sau NGINX cổng 443
    └── Caddyfile         # Cấu hình mẫu chạy sau Caddy (tự động HTTPS)
```

---

## Ghi chú kỹ thuật (cho báo cáo / kiểm tra mật mã)
- **Thỏa thuận khóa:** SPAKE2 trên P-256 (RFC 9382, tối đa 4 lần đoán sai trực tuyến) kết hợp tùy chọn khóa hậu lượng tử ML-KEM-768 (FIPS 203, bật mặc định qua `--pq=true`, có thể thêm `--psk`).
- **Mã hóa dữ liệu:** AES-256-GCM với nonce tách biệt theo chiều truyền và từng máy trong nhóm.
- **Toàn vẹn dữ liệu:** SHA-256 cho từng mảnh 256 KB (gộp cây Merkle trong chế độ nhóm) và kiểm tra lại SHA-256 toàn tệp trước khi hoàn tất.
