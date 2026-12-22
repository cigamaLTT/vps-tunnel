#!/usr/bin/env python3
"""Live test against the configured VPS; publishes only disposable test handlers."""
import collections
import http.server
import json
from pathlib import Path
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parent.parent
CLI = str(ROOT / "bin/vps-tunnel")
counts = collections.Counter()
counts_lock = threading.Lock()

def cli(*args):
    return subprocess.check_output([CLI, *args], text=True, stderr=subprocess.STDOUT)

class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        with counts_lock:
            counts[(self.headers.get("Host"), self.path)] += 1
        assert not self.headers.get("X-Vps-Tunnel-Key"), "secret reached origin"
        body = (self.headers.get("Host", "") + " " + self.path).encode()
        self.send_response(200)
        if self.path.startswith("/private"):
            self.send_header("Cache-Control", "private, max-age=120")
        else:
            self.send_header("Cache-Control", "public, max-age=120")
        if self.path.startswith("/cookie"):
            self.send_header("Set-Cookie", "smoke=example; Secure; HttpOnly")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

def fetch(host, path, headers=None, retry=False):
    deadline = time.monotonic() + (60 if retry else 1)
    while True:
        try:
            req = urllib.request.Request("https://" + host + path, headers=headers or {})
            with urllib.request.urlopen(req, timeout=30) as response:
                return response.status, response.headers, response.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read().decode()
        except (urllib.error.URLError, TimeoutError, ssl.SSLError):
            if time.monotonic() > deadline:
                raise
            time.sleep(2)

def wait_routes(names, online=True):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            status = json.loads(cli("status"))
            apps = {a["name"]: a for a in status["apps"]}
            if all(name in apps and apps[name]["online"] == online for name in names):
                return status
        except subprocess.CalledProcessError:
            pass
        time.sleep(2)
    raise AssertionError("routes did not reach expected state")

def main():
    config = json.loads((Path.home() / ".config/vps-tunnel/config.json").read_text())
    if config["apps"]:
        raise SystemExit("Live smoke test expects no existing apps, because it briefly stops the client service")
    suffix = uuid.uuid4().hex[:8]
    names = ["smoke-a-" + suffix, "smoke-b-" + suffix]
    hosts = [name + "." + config["domain"] for name in names]
    origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    origin.daemon_threads = True
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    port = origin.server_address[1]
    try:
        for name in names:
            cli("add", name, "--url", "http://127.0.0.1:" + str(port))
        wait_routes(names)
        for host in hosts:
            status, headers, body = fetch(host, "/asset.js", retry=True)
            assert status == 200 and headers.get("X-Vps-Tunnel-Cache") == "MISS", (status, dict(headers), body)
            assert host in body
            status, headers, body = fetch(host, "/asset.js")
            assert status == 200 and headers.get("X-Vps-Tunnel-Cache") == "HIT"
            assert counts[(host, "/asset.js")] == 1
        print("PASS two apps: DNS, trusted HTTPS, independent host routing, MISS -> HIT", flush=True)
        host = hosts[0]
        for path, headers in [("/asset.js", {"Cookie": "session=example"}), ("/asset.js", {"Authorization": "Bearer example"}), ("/private.css", {}), ("/cookie.css", {})]:
            status, response_headers, body = fetch(host, path, headers)
            assert status == 200 and response_headers.get("X-Vps-Tunnel-Cache") == "BYPASS", (path, dict(response_headers))
        print("PASS Cookie, Authorization, private and Set-Cookie bypass shared cache", flush=True)
        cli("purge", names[0])
        assert fetch(host, "/asset.js")[1].get("X-Vps-Tunnel-Cache") == "MISS"
        print("PASS per-app cache purge", flush=True)
        cli("stop")
        wait_routes(names, online=False)
        assert fetch(host, "/asset.js")[1].get("X-Vps-Tunnel-Cache") == "HIT"
        assert fetch(host, "/not-cached")[0] == 503
        cli("start")
        wait_routes(names)
        assert fetch(host, "/after-reconnect")[0] == 200
        print("PASS disconnected client: fresh cache still works, misses return 503, reconnect restores origin", flush=True)
        # SIGKILL exercises systemd recovery and a new SSH connection/remote ports.
        subprocess.run(["systemctl", "--user", "kill", "--signal=KILL", "vps-tunnel-client"], check=True)
        time.sleep(5)
        wait_routes(names)
        assert fetch(host, "/after-process-restart")[0] == 200
        print("PASS automatic process restart and SSH reconnection", flush=True)
        with urllib.request.urlopen("https://" + config["domain"] + "/", timeout=20) as response:
            assert response.status == 200
        print("PASS existing public static page still returns 200", flush=True)
        print(json.dumps(json.loads(cli("status")), indent=2), flush=True)
    finally:
        cli("start")
        for name in names:
            try:
                cli("remove", name)
            except subprocess.CalledProcessError:
                pass
        time.sleep(3)
        origin.shutdown()
        origin.server_close()
        print("Disposable apps removed; client service left running.", flush=True)

if __name__ == "__main__":
    main()
