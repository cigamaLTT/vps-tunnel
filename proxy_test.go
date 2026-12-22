package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fixture struct {
	server *tunnelServer
	public *httptest.Server
	origin *httptest.Server
	local  *httptest.Server
	app    App
	owner  string
	secret string
	dir    string
}

func setupProxy(t *testing.T, handler http.Handler) *fixture {
	t.Helper()
	f := &fixture{dir: t.TempDir(), owner: randomID(), secret: randomID()}
	f.local = httptest.NewServer(handler)
	t.Cleanup(f.local.Close)
	f.app = App{Name: "one", URL: f.local.URL, Hostname: "one.example.test", Cache: "auto", TTL: 60}
	f.origin = httptest.NewServer(originHandler(f.app, f.secret, http.DefaultTransport))
	t.Cleanup(f.origin.Close)
	var err error
	f.server, err = newTunnelServer(f.dir, 16)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.server.transport.CloseIdleConnections)
	u, _ := url.Parse(f.origin.URL)
	_, port, _ := net.SplitHostPort(u.Host)
	p, _ := strconv.Atoi(port)
	reg := registration{App: f.app, Port: p, Secret: f.secret}
	syncRoutes(t, f.server, syncRequest{Owner: f.owner, Apps: []registration{reg}}, 200)
	f.public = httptest.NewServer(f.server)
	t.Cleanup(f.public.Close)
	return f
}

func syncRoutes(t *testing.T, s *tunnelServer, body syncRequest, want int) {
	t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "/sync", bytes.NewReader(b))
	w := httptest.NewRecorder()
	s.adminHandler().ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("sync status=%d body=%s", w.Code, w.Body.String())
	}
}

func fetch(t *testing.T, client *http.Client, address, host, method, path string, headers map[string]string) (int, http.Header, string) {
	t.Helper()
	r, err := http.NewRequest(method, address+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = host
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(b)
}

func TestProxyCacheIsolationAndPrivacy(t *testing.T) {
	var count atomic.Int64
	f := setupProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.Header.Get("X-Vps-Tunnel-Key") != "" {
			t.Error("tunnel secret leaked to origin")
		}
		if r.URL.Path == "/private.css" {
			w.Header().Set("Cache-Control", "private, max-age=60")
		} else if r.URL.Path == "/cookie.css" {
			w.Header().Set("Set-Cookie", "session=secret")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=60")
		}
		fmt.Fprint(w, r.Host+" "+r.URL.RequestURI())
	}))
	get := func(path string, headers map[string]string) (http.Header, string) {
		status, h, b := fetch(t, f.public.Client(), f.public.URL, f.app.Hostname, "GET", path, headers)
		if status != 200 {
			t.Fatalf("status=%d", status)
		}
		return h, b
	}
	h, _ := get("/asset.js?q=1", nil)
	if h.Get("X-Vps-Tunnel-Cache") != "MISS" {
		t.Fatal(h)
	}
	h, body := get("/asset.js?q=1", nil)
	if h.Get("X-Vps-Tunnel-Cache") != "HIT" || count.Load() != 1 || !strings.Contains(body, f.app.Hostname) {
		t.Fatalf("not cached: %v count=%d body=%s", h, count.Load(), body)
	}
	h, _ = get("/asset.js?q=2", nil)
	if h.Get("X-Vps-Tunnel-Cache") != "MISS" {
		t.Fatal("query keys collided")
	}
	for _, headers := range []map[string]string{{"Cookie": "sid=x"}, {"Authorization": "Bearer x"}, {"Range": "bytes=0-2"}, {"If-None-Match": "abc"}, {"Cache-Control": "no-cache"}} {
		h, _ = get("/asset.js?q=1", headers)
		if h.Get("X-Vps-Tunnel-Cache") != "BYPASS" {
			t.Fatalf("private request cached: %v %v", headers, h)
		}
	}
	for _, path := range []string{"/private.css", "/cookie.css"} {
		for i := 0; i < 2; i++ {
			h, _ = get(path, nil)
			if h.Get("X-Vps-Tunnel-Cache") != "BYPASS" {
				t.Fatalf("private response cached: %s", path)
			}
		}
	}
	f.server.mu.Lock()
	other := f.server.routes[f.app.Hostname]
	other.App.Name = "two"
	other.App.Hostname = "two.example.test"
	f.server.routes[other.App.Hostname] = other
	f.server.mu.Unlock()
	_, h, body = fetch(t, f.public.Client(), f.public.URL, other.App.Hostname, "GET", "/asset.js?q=1", nil)
	if h.Get("X-Vps-Tunnel-Cache") != "MISS" || !strings.Contains(body, other.App.Hostname) {
		t.Fatalf("host caches collided: %s", body)
	}
	// A successful mutation invalidates this app's existing cache.
	fetch(t, f.public.Client(), f.public.URL, f.app.Hostname, "POST", "/update", nil)
	h, _ = get("/asset.js?q=1", nil)
	if h.Get("X-Vps-Tunnel-Cache") != "MISS" {
		t.Fatal("mutation did not invalidate cache")
	}
}

func TestHostPortCannotPoisonCanonicalHostCache(t *testing.T) {
	f := setupProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		fmt.Fprint(w, r.Host)
	}))
	for _, host := range []string{f.app.Hostname + ":444", f.app.Hostname} {
		_, h, body := fetch(t, f.public.Client(), f.public.URL, host, "GET", "/asset.js", nil)
		if body != host || h.Get("X-Vps-Tunnel-Cache") != "MISS" {
			t.Fatalf("Host variants shared cache: %q %v", body, h)
		}
	}
}

func TestVaryFreshnessAndModes(t *testing.T) {
	a := App{Name: "a", URL: "http://localhost:3000", Hostname: "a.example.test", Cache: "auto", TTL: 60}
	r := httptest.NewRequest("GET", "http://a.example.test/file.js", nil)
	for _, tc := range []struct {
		cc, vary, age string
		status        int
		want          bool
	}{{"public, max-age=60", "", "", 200, true}, {"no-store, max-age=60", "", "", 200, false}, {"max-age=60", "*", "", 200, false}, {"max-age=60", "Cookie", "", 200, false}, {"max-age=60", "", "70", 200, false}, {"s-maxage=0, max-age=60", "", "", 200, false}, {"max-age=60", "", "", 500, false}, {"", "", "", 200, true}} {
		resp := &http.Response{StatusCode: tc.status, Header: make(http.Header)}
		resp.Header.Set("Cache-Control", tc.cc)
		resp.Header.Set("Vary", tc.vary)
		resp.Header.Set("Age", tc.age)
		_, _, got := cacheLifetime(a, r, resp)
		if got != tc.want {
			t.Errorf("%+v: got %v", tc, got)
		}
	}
	f := setupProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		w.Header().Set("Vary", "Accept-Language")
		fmt.Fprint(w, r.Header.Get("Accept-Language"))
	}))
	for _, lang := range []string{"vi", "en", "vi"} {
		_, _, b := fetch(t, f.public.Client(), f.public.URL, f.app.Hostname, "GET", "/lang", map[string]string{"Accept-Language": lang})
		if b != lang {
			t.Fatalf("Vary ignored: got %s for %s", b, lang)
		}
	}
	a.Cache = "static"
	r = httptest.NewRequest("GET", "http://a.example.test/api", nil)
	_, _, ok := cacheLifetime(a, r, &http.Response{StatusCode: 200, Header: http.Header{"Cache-Control": []string{"public, max-age=60"}}})
	if ok {
		t.Fatal("static-only mode cached API")
	}
}

func TestOfflineCachePersistenceAndAdminIsolation(t *testing.T) {
	f := setupProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		fmt.Fprint(w, "asset")
	}))
	fetch(t, f.public.Client(), f.public.URL, f.app.Hostname, "GET", "/asset.css", nil)
	f.origin.Close()
	restarted, err := newTunnelServer(f.dir, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.transport.CloseIdleConnections()
	p := httptest.NewServer(restarted)
	defer p.Close()
	status, h, b := fetch(t, p.Client(), p.URL, f.app.Hostname, "GET", "/asset.css", nil)
	if status != 200 || h.Get("X-Vps-Tunnel-Cache") != "HIT" || b != "asset" {
		t.Fatalf("disk cache lost: %d %v %s", status, h, b)
	}
	status, _, _ = fetch(t, p.Client(), p.URL, f.app.Hostname, "GET", "/uncached", nil)
	if status != 503 {
		t.Fatalf("offline miss=%d", status)
	}
	status, _, _ = fetch(t, p.Client(), p.URL, "unregistered.example.test", "GET", "/status", nil)
	if status != 404 {
		t.Fatal("admin endpoint publicly reachable")
	}
	r := httptest.NewRequest("GET", "/ask?domain=unregistered.example.test", nil)
	w := httptest.NewRecorder()
	restarted.askHandler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("unknown TLS domain allowed")
	}
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(f.origin.URL, "http://"))
	pn, _ := strconv.Atoi(port)
	syncRoutes(t, restarted, syncRequest{Owner: randomID(), Apps: []registration{{App: f.app, Port: pn, Secret: randomID()}}}, 409)
	syncRoutes(t, restarted, syncRequest{Owner: f.owner, Apps: []registration{}}, 200)
	if restarted.cache.stats()["entries"] != 0 {
		t.Fatal("removing app left cache entries")
	}
}

func TestWebSocketUpgradeAndOriginAuthentication(t *testing.T) {
	f := setupProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		b := make([]byte, 4)
		if _, err = io.ReadFull(conn, b); err == nil {
			_, _ = conn.Write([]byte("pong"))
		}
	}))
	r, _ := http.NewRequest("GET", f.public.URL+"/ws", nil)
	r.Host = f.app.Hostname
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	resp, err := f.public.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 101 {
		t.Fatalf("upgrade failed: %d", resp.StatusCode)
	}
	stream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatal("not bidirectional")
	}
	_, _ = stream.Write([]byte("ping"))
	b := make([]byte, 4)
	if _, err = io.ReadFull(stream, b); err != nil || string(b) != "pong" {
		t.Fatalf("upgrade stream: %s %v", b, err)
	}
	status, _, _ := fetch(t, f.origin.Client(), f.origin.URL, f.app.Hostname, "GET", "/", nil)
	if status != 403 {
		t.Fatal("origin tunnel accepted missing nonce")
	}
}

func TestSSEFlushAndLargeResponses(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	f := setupProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/events" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "public, max-age=60")
			fmt.Fprint(w, "data: first\n\n")
			w.(http.Flusher).Flush()
			<-release
			return
		}
		w.Header().Set("Cache-Control", "max-age=60")
		w.Header().Set("Content-Length", strconv.Itoa((8<<20)+1))
		_, _ = io.CopyN(w, zeroReader{}, (8<<20)+1)
	}))
	r, _ := http.NewRequest("GET", f.public.URL+"/events", nil)
	r.Host = f.app.Hostname
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal("SSE headers not flushed:", err)
	}
	b := make([]byte, len("data: first\n\n"))
	_, err = io.ReadFull(resp.Body, b)
	resp.Body.Close()
	if err != nil || string(b) != "data: first\n\n" {
		t.Fatal("SSE event buffered", err)
	}
	_, h, body := fetch(t, f.public.Client(), f.public.URL, f.app.Hostname, "GET", "/large", nil)
	if len(body) != (8<<20)+1 {
		t.Fatal("large body truncated")
	}
	if h.Get("X-Vps-Tunnel-Cache") == "HIT" || f.server.cache.stats()["entries"] != 0 {
		t.Fatal("SSE or large response cached")
	}
}

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func TestDiskCacheLimitAndExpiry(t *testing.T) {
	dir := t.TempDir()
	c, err := newCache(dir, 3000, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		c.put(fmt.Sprintf("%d.cache", i), cacheEntry{App: "a", Status: 200, Header: make(http.Header), Body: bytes.Repeat([]byte("x"), 900), Stored: time.Now(), Expires: time.Now().Add(time.Minute)})
	}
	stats := c.stats()
	if stats["bytes"] > 3000 || stats["entries"] >= 4 || stats["entries"] == 0 {
		t.Fatalf("cache limit not enforced: %v", stats)
	}
	entries, _ := os.ReadDir(dir)
	for _, f := range entries {
		info, _ := os.Stat(filepath.Join(dir, f.Name()))
		if info.Mode().Perm() != 0600 {
			t.Fatal("cache file permissions", info.Mode())
		}
	}
	c.put("expired.cache", cacheEntry{App: "a", Header: make(http.Header), Expires: time.Now().Add(-time.Second)})
	if c.get("expired.cache", httptest.NewRequest("GET", "/", nil)) != nil {
		t.Fatal("expired response served")
	}
	c.purge("")
	if c.stats()["bytes"] != 0 {
		t.Fatal("purge did not reclaim disk")
	}
}

func TestPurgePreventsInFlightResponseRepopulation(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	first.Store(true)
	f := setupProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			w.WriteHeader(204)
			return
		}
		w.Header().Set("Cache-Control", "max-age=60")
		if first.CompareAndSwap(true, false) {
			close(started)
			<-release
			fmt.Fprint(w, "old")
		} else {
			fmt.Fprint(w, "new")
		}
	}))
	done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest("GET", f.public.URL+"/asset.js", nil)
		req.Host = f.app.Hostname
		resp, err := f.public.Client().Do(req)
		if err == nil {
			_, err = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		done <- err
	}()
	<-started
	fetch(t, f.public.Client(), f.public.URL, f.app.Hostname, "POST", "/update", nil)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_, h, body := fetch(t, f.public.Client(), f.public.URL, f.app.Hostname, "GET", "/asset.js", nil)
	if body != "new" || h.Get("X-Vps-Tunnel-Cache") != "MISS" {
		t.Fatalf("stale response repopulated cache: %q %v", body, h)
	}
}
