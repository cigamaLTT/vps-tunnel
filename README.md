# vps-tunnel

Đưa nhiều app HTTP/HTTPS trên máy cá nhân ra Internet qua một VPS (thử trên Google Cloud). Mỗi app có hostname riêng; client tự nối lại và cập nhật route khi thêm/xóa app. Không cần mở cổng trên router máy cá nhân.

```text
Trình duyệt -> HTTPS/Caddy trên VPS -> proxy + disk cache
                                      |
                             SSH reverse tunnel
                                      |
                         client -> app localhost/LAN
```

DNS chỉ ánh xạ tên miền về VPS. Nội dung được reverse proxy và cache tại VPS. Đây không phải DNS resolver hay bản sao đầy đủ của Cloudflare: bản này phục vụ HTTP/HTTPS, WebSocket và SSE; không xuất bản trực tiếp TCP/UDP như PostgreSQL, SSH hoặc game server.

## Cài đặt

VPS cần Caddy, SSH và quyền `sudo -n`. Build rồi chạy script triển khai (cài server lên VPS, client + systemd user service trên máy cá nhân):

```bash
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/vps-tunnel .
VPS_TUNNEL_SERVER=203.0.113.10 VPS_TUNNEL_USER=me \
  VPS_TUNNEL_IDENTITY=~/.ssh/id_ed25519 python3 scripts/deploy.py
```

Biến tùy chọn: `VPS_TUNNEL_KNOWN_HOSTS`, `VPS_TUNNEL_HOST_KEY_ALIAS`, `VPS_TUNNEL_DOMAIN` (mặc định `<ip-gạch-ngang>.sslip.io`).

## Dùng

Thêm app đang chạy ở cổng bất kỳ:

```bash
vps-tunnel add myapp --url http://127.0.0.1:3000
# https://myapp.203-0-113-10.sslip.io

vps-tunnel add api --url http://127.0.0.1:8080 --cache off
vps-tunnel list
vps-tunnel status
vps-tunnel logs
vps-tunnel purge myapp
vps-tunnel remove myapp
```

Client áp dụng thay đổi trong khoảng 2 giây. Lệnh `add` cùng tên sẽ cập nhật app đó. Khóa SSH không được chép lên VPS. Client kiểm tra host key đã được ghim trong known_hosts, không bỏ qua xác thực máy chủ.

App cần chạy sẵn. Với dev server giới hạn Host, thêm hostname vào allowed hosts của framework hoặc dùng:

```bash
vps-tunnel add dev --url http://127.0.0.1:5173 --host-header localhost:5173
```

Mở tunnel tạm thời, Ctrl+C để đóng và xóa route:

```bash
vps-tunnel up --url http://127.0.0.1:3000
```

Tên miền riêng:

```bash
# Tạo DNS A myapp.example.com -> <IP VPS> trước.
vps-tunnel add myapp --url http://127.0.0.1:3000 --hostname myapp.example.com
```

Caddy cấp/gia hạn HTTPS cho hostname đã đăng ký; lần truy cập đầu có thể chờ cấp chứng chỉ. Tên miền sslip.io là phương án dùng ngay, phụ thuộc DNS của sslip.io và giới hạn cấp chứng chỉ của CA. Nếu VPS đổi IP, cần cập nhật config client và DNS/hostname.

## Cache

- Cache trên đĩa VPS tối đa **256 MiB**, mỗi response tối đa **8 MiB**, tối đa 4 response được buffer cùng lúc; loại bỏ mục ít dùng khi đầy.
- `--cache auto`: tôn trọng `s-maxage`, `max-age`, `Expires`; file CSS/JS/ảnh/font/WASM không có chỉ dẫn freshness được cache với `--ttl` (mặc định 5 phút). HTML/API không có freshness rõ ràng không được cache. TTL tối đa 24 giờ.
- `--cache static`: chỉ cache các loại file tĩnh nói trên. `--cache off`: chuyển tiếp toàn bộ.
- Không cache request có Cookie, Authorization, Range, điều kiện `If-*`, Upgrade hoặc yêu cầu không dùng cache; không cache response private/no-store/no-cache, Set-Cookie, lỗi, Vary `*`/Cookie/Authorization hay SSE.
- Phân biệt app, origin, query string, encoding và các header `Vary`. Chỉ giữ một biến thể Vary cho mỗi URL/encoding; request khác vẫn đúng nhưng có thể cache miss.
- `X-Vps-Tunnel-Cache: HIT | MISS | BYPASS` cho biết kết quả. `Age` được cập nhật khi HIT.
- Cache tươi còn dùng được khi client offline hoặc proxy khởi động lại. Cache hết hạn/miss và client offline trả 503; không tự phát nội dung hết hạn. HTML/API động vẫn cần máy cá nhân hoạt động.
- Request thay đổi dữ liệu thành công xóa cache của app. `purge` tăng thế hệ cache để response đang tải không ghi lại cache vừa xóa.
- Cache giảm số request và dữ liệu đi từ máy cá nhân lên VPS. Dữ liệu **từ VPS tới người dùng vẫn tính outbound Google Cloud**.

Đây là cache bảo thủ cho app nhỏ, không triển khai toàn bộ tính năng shared HTTP cache (ví dụ conditional revalidation, stale-while-revalidate, caching range responses).

## Vận hành

Máy cá nhân:

```bash
vps-tunnel start
vps-tunnel stop
vps-tunnel restart
systemctl --user status vps-tunnel-client
```

Config: `~/.config/vps-tunnel/config.json`. Có thể dùng biến `VPS_TUNNEL_CONFIG` để chỉ định file khác. Service đọc file theo chu kỳ; thay đổi thông tin SSH cần `vps-tunnel restart`.

VPS:

```bash
systemctl --user status vps-tunnel-server
journalctl --user -u vps-tunnel-server -n 50
```

Binary/state/cache: `~/.local/share/vps-tunnel/`. Proxy chỉ nghe loopback `127.0.0.1:18765`; endpoint duyệt chứng chỉ chỉ nghe `127.0.0.1:18764`. API quản lý dùng Unix socket 0600 và được truy cập qua SSH. Mỗi listener tunnel có khóa ngẫu nhiên riêng để port cũ bị tái sử dụng không trỏ nhầm ứng dụng.

Script triển khai giữ nguyên các site đã có trong Caddyfile, chỉ thêm một catch-all HTTPS có kiểm tra hostname trước khi cấp chứng chỉ.

## Build và kiểm thử

```bash
go test -race ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/vps-tunnel .
```

`scripts/deploy.py` cài binary và các user service cho môi trường hiện tại, sao lưu Caddyfile, validate trước khi reload. Chỉ chạy khi có quyền triển khai trên VPS.

Rollback: dừng service client/server, khôi phục bản `/etc/caddy/Caddyfile.pre-vps-tunnel-*` đã ghi trong `deployment.json`, chạy `caddy validate` rồi reload Caddy.
