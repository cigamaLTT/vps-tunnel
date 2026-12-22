#!/usr/bin/env python3
"""Install the verified build on the existing VPS and local user's systemd."""
import datetime
import getpass
import json
import os
from pathlib import Path
import shlex
import subprocess

ROOT = Path(__file__).resolve().parent.parent
HOME_DIR = Path.home()
# Deployment target comes from the environment, e.g.
#   VPS_TUNNEL_SERVER=203.0.113.10 VPS_TUNNEL_USER=me python3 scripts/deploy.py
SERVER = os.environ.get("VPS_TUNNEL_SERVER") or "203.0.113.10"
USER = os.environ.get("VPS_TUNNEL_USER") or getpass.getuser()
REMOTE_DIR = f"/home/{USER}/.local/share/vps-tunnel"
IDENTITY = os.environ.get("VPS_TUNNEL_IDENTITY") or str(HOME_DIR / ".ssh/id_ed25519")
KNOWN_HOSTS = os.environ.get("VPS_TUNNEL_KNOWN_HOSTS") or str(HOME_DIR / ".ssh/known_hosts")
HOST_KEY_ALIAS = os.environ.get("VPS_TUNNEL_HOST_KEY_ALIAS") or SERVER
DOMAIN = os.environ.get("VPS_TUNNEL_DOMAIN") or SERVER.replace(".", "-") + ".sslip.io"
SSH_OPTIONS = ["-i", IDENTITY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=" + HOST_KEY_ALIAS, "-o", "UserKnownHostsFile=" + KNOWN_HOSTS]

def remote(script, data=None):
    return subprocess.run(["ssh", *SSH_OPTIONS, f"{USER}@{SERVER}", script], input=data, text=True, check=True, capture_output=True).stdout

def upload(source, target):
    subprocess.run(["scp", *SSH_OPTIONS, str(source), f"{USER}@{SERVER}:{target}"], check=True)

def main():
    binary = ROOT / "bin/vps-tunnel"
    if not binary.is_file():
        raise SystemExit("Build bin/vps-tunnel first")
    previous = remote("sudo -n cat /etc/caddy/Caddyfile")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup = "/etc/caddy/Caddyfile.pre-vps-tunnel-" + stamp
    # This installer preserves the existing named site, and adds only one managed block.
    marker = "# vps-tunnel managed configuration"
    if marker in previous:
        caddy = previous
    else:
        if previous.lstrip().startswith("{"):
            raise SystemExit("Caddyfile already has global options; merge on_demand_tls manually")
        caddy = """# vps-tunnel managed configuration
{
    on_demand_tls {
        ask http://127.0.0.1:18764/ask
    }
}

""" + previous + """

https:// {
    tls {
        on_demand
    }
    reverse_proxy 127.0.0.1:18765
}

http:// {
    redir https://{host}{uri} permanent
}
"""
    server_unit = f"""[Unit]
Description=VPS Tunnel relay and disk cache
After=network-online.target

[Service]
ExecStart={REMOTE_DIR}/vps-tunnel serve --state-dir {REMOTE_DIR} --cache-mb 256
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=yes
MemoryHigh=128M
MemoryMax=192M
TasksMax=128
LimitNOFILE=8192
Environment=GOMEMLIMIT=128MiB
Environment=GOMAXPROCS=1
TimeoutStopSec=15

[Install]
WantedBy=default.target
"""
    remote(f"umask 077; mkdir -p {REMOTE_DIR} /home/{USER}/.config/systemd/user")
    upload(binary, REMOTE_DIR + "/vps-tunnel.new")
    remote("cat > " + REMOTE_DIR + "/Caddyfile.staged", caddy)
    remote("cat > /home/" + USER + "/.config/systemd/user/vps-tunnel-server.service", server_unit)
    # Validate without touching the live Caddy configuration.
    print(remote("sudo -n /usr/bin/caddy validate --config " + REMOTE_DIR + "/Caddyfile.staged --adapter caddyfile"), end="")
    remote(f"chmod 700 {REMOTE_DIR}/vps-tunnel.new && mv {REMOTE_DIR}/vps-tunnel.new {REMOTE_DIR}/vps-tunnel && sudo -n loginctl enable-linger {USER} && systemctl --user daemon-reload && systemctl --user enable vps-tunnel-server && systemctl --user restart vps-tunnel-server && systemctl --user is-active vps-tunnel-server")
    try:
        remote("sudo -n cp -p /etc/caddy/Caddyfile " + shlex.quote(backup) + " && sudo -n install -o root -g root -m 644 " + REMOTE_DIR + "/Caddyfile.staged /etc/caddy/Caddyfile && sudo -n systemctl reload caddy")
    except subprocess.CalledProcessError:
        remote("sudo -n cp -p " + shlex.quote(backup) + " /etc/caddy/Caddyfile && sudo -n systemctl reload caddy")
        raise
    local_bin = HOME_DIR / ".local/bin"
    local_bin.mkdir(parents=True, exist_ok=True)
    link = local_bin / "vps-tunnel"
    if link.exists() or link.is_symlink():
        if not link.is_symlink() or link.resolve() != binary:
            raise SystemExit("Refusing to replace unrelated " + str(link))
    else:
        link.symlink_to(binary)
    config = HOME_DIR / ".config/vps-tunnel/config.json"
    if not config.exists():
        subprocess.run([str(binary), "init", "--server", SERVER, "--user", USER, "--identity", IDENTITY, "--known-hosts", KNOWN_HOSTS, "--host-key-alias", HOST_KEY_ALIAS, "--domain", DOMAIN, "--remote-socket", REMOTE_DIR + "/control.sock"], check=True)
    unit_dir = HOME_DIR / ".config/systemd/user"
    unit_dir.mkdir(parents=True, exist_ok=True)
    client_unit = f"""[Unit]
Description=VPS Tunnel client
After=network-online.target

[Service]
ExecStart={binary} run
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=yes
MemoryMax=128M
TasksMax=128
Environment=GOMEMLIMIT=64MiB
TimeoutStopSec=20

[Install]
WantedBy=default.target
"""
    (unit_dir / "vps-tunnel-client.service").write_text(client_unit)
    subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "--user", "enable", "--now", "vps-tunnel-client"], check=True)
    record_path = ROOT / "deployment.json"
    record = json.loads(record_path.read_text()) if record_path.exists() else {}
    record.update({"server": SERVER, "remote_dir": REMOTE_DIR, "caddy_backup": record.get("caddy_backup", backup), "latest_caddy_backup": backup, "deployed_at": stamp})
    record_path.write_text(json.dumps(record, indent=2) + "\n")
    print("Installed. Caddy backup:", backup)

if __name__ == "__main__":
    main()
