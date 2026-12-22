# vps-tunnel

Expose HTTP apps running on your laptop through a VPS you already have, each on its own HTTPS hostname. Think of a self-hosted Cloudflare Tunnel: no ports opened on your router, and the VPS keeps a small cache in front of your machine.

```
browser ──HTTPS──▶ Caddy (VPS) ──▶ proxy + disk cache ──SSH reverse tunnel──▶ client ──▶ localhost:3000
```

HTTP, WebSocket and SSE work. Raw TCP/UDP (databases, SSH, game servers) does not.

## Setup

The VPS needs Caddy, SSH access and passwordless `sudo`.

```sh
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/vps-tunnel .

VPS_TUNNEL_SERVER=203.0.113.10 VPS_TUNNEL_USER=me \
VPS_TUNNEL_IDENTITY=~/.ssh/id_ed25519 \
python3 scripts/deploy.py
```

`deploy.py` installs the server as a systemd user service on the VPS and the client on your machine. It backs up the existing Caddyfile, keeps your current sites, and adds a catch-all that only issues certificates for registered hostnames.

Optional: `VPS_TUNNEL_KNOWN_HOSTS`, `VPS_TUNNEL_HOST_KEY_ALIAS`, `VPS_TUNNEL_DOMAIN` (defaults to `<ip-with-dashes>.sslip.io`).

## Usage

```sh
vps-tunnel add myapp --url http://127.0.0.1:3000
# → https://myapp.203-0-113-10.sslip.io

vps-tunnel add api --url http://127.0.0.1:8080 --cache off
vps-tunnel add blog --url http://127.0.0.1:4000 --hostname blog.example.com   # A record → VPS IP

vps-tunnel list
vps-tunnel status
vps-tunnel logs
vps-tunnel purge myapp
vps-tunnel remove myapp
```

Changes are picked up within a couple of seconds. For a throwaway tunnel that disappears on Ctrl+C:

```sh
vps-tunnel up --url http://127.0.0.1:3000
```

Dev servers that check the `Host` header (Vite, etc.) can be given one explicitly:

```sh
vps-tunnel add dev --url http://127.0.0.1:5173 --host-header localhost:5173
```

## Caching

Each app picks a mode with `--cache`:

- `auto` (default): follows `Cache-Control` / `Expires`; static assets without headers are kept for `--ttl` (5 min)
- `static`: static assets only
- `off`

The cache lives on the VPS disk (256 MiB total, 8 MiB per response, LRU). Requests with cookies, auth or ranges are never cached, nor are private or `Set-Cookie` responses. A successful POST, PUT, PATCH or DELETE clears the app's cache. Fresh entries are still served while your laptop is offline.

Responses carry `X-Vps-Tunnel-Cache: HIT | MISS | BYPASS`.

## Security

- SSH keys stay on your machine; the client pins the VPS host key.
- The proxy and the certificate check listen on loopback only. Management goes over a `0600` Unix socket via SSH.
- Each tunnel listener has its own random key, so a reused port can't be routed to the wrong app.

## Configuration

Client config is at `~/.config/vps-tunnel/config.json` (override with `VPS_TUNNEL_CONFIG`). Server state and cache are in `~/.local/share/vps-tunnel/` on the VPS.

```sh
systemctl --user status vps-tunnel-client     # laptop
systemctl --user status vps-tunnel-server     # VPS
```

## Development

```sh
go test -race ./...
go vet ./...
```
