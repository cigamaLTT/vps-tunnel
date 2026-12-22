package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type registration struct {
	App         App       `json:"app"`
	Port        int       `json:"port"`
	Secret      string    `json:"secret"`
	Owner       string    `json:"owner"`
	ActiveUntil time.Time `json:"active_until"`
}
type syncRequest struct {
	Owner string         `json:"owner"`
	Apps  []registration `json:"apps"`
}
type tunnelServer struct {
	mu        sync.RWMutex
	routes    map[string]registration
	cache     *diskCache
	stateFile string
	transport *http.Transport
	requests  atomic.Int64
}

func newTunnelServer(dir string, cacheMB int64) (*tunnelServer, error) {
	cache, err := newCache(filepath.Join(dir, "cache"), cacheMB<<20, 8<<20)
	if err != nil {
		return nil, err
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = 30 * time.Second
	t.MaxIdleConns = 64
	t.MaxIdleConnsPerHost = 8
	t.DisableCompression = true
	t.MaxResponseHeaderBytes = 64 << 10
	s := &tunnelServer{routes: map[string]registration{}, cache: cache, stateFile: filepath.Join(dir, "routes.json"), transport: t}
	if b, err := os.ReadFile(s.stateFile); err == nil {
		var saved []registration
		if err = json.Unmarshal(b, &saved); err != nil {
			return nil, fmt.Errorf("read saved routes: %w", err)
		}
		for _, r := range saved {
			if validateApp(r.App) != nil {
				return nil, fmt.Errorf("invalid saved route")
			}
			r.ActiveUntil = time.Time{}
			s.routes[r.App.Hostname] = r
		}
	}
	return s, nil
}

func (s *tunnelServer) lookup(host string) (registration, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.routes[strings.ToLower(strings.TrimSuffix(host, "."))]
	return r, ok
}

func (s *tunnelServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.requests.Add(1)
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	route, ok := s.lookup(host)
	if !ok {
		http.Error(w, "No app registered for this hostname.", http.StatusNotFound)
		return
	}
	cacheable := route.App.Cache != "off" && requestCacheable(r)
	key := cacheKey(route.App, r)
	var epoch uint64
	if cacheable {
		if e := s.cache.get(key, r); e != nil {
			writeCached(w, e)
			return
		}
		epoch = s.cache.epoch(route.App.Name)
	}
	if _, onlyCached := directives(strings.Join(r.Header.Values("Cache-Control"), ","))["only-if-cached"]; onlyCached {
		http.Error(w, "No suitable cached response.", http.StatusGatewayTimeout)
		return
	}
	if time.Now().After(route.ActiveUntil) {
		w.Header().Set("Retry-After", "5")
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "App is offline. Start vps-tunnel on the origin machine.", http.StatusServiceUnavailable)
		return
	}
	target := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", route.Port)}
	p := &httputil.ReverseProxy{
		Transport:     s.transport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
			// Only Caddy reaches this loopback listener. It already sanitizes these headers.
			for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host"} {
				if v := pr.In.Header.Get(h); v != "" {
					pr.Out.Header.Set(h, v)
				}
			}
			pr.Out.Header.Set("X-Vps-Tunnel-Key", route.Secret)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "Origin tunnel is unavailable.", http.StatusBadGateway)
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("X-Vps-Tunnel-Key")
			resp.Header.Set("X-Vps-Tunnel-Cache", "BYPASS")
			if r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS" && r.Method != "TRACE" && resp.StatusCode < 400 {
				s.cache.purge(route.App.Name)
			}
			if !cacheable {
				return nil
			}
			ttl, age, allowed := cacheLifetime(route.App, r, resp)
			if !allowed {
				return nil
			}
			resp.Header.Set("X-Vps-Tunnel-Cache", "MISS")
			if resp.ContentLength > s.cache.object {
				return nil
			}
			select {
			case s.cache.slots <- struct{}{}:
			default:
				return nil
			}
			defer func() { <-s.cache.slots }()
			freshnessStart := time.Now()
			original := resp.Body
			body, err := io.ReadAll(io.LimitReader(original, s.cache.object+1))
			if err != nil {
				original.Close()
				return err
			}
			if int64(len(body)) > s.cache.object {
				resp.Body = joinedBody{io.MultiReader(bytes.NewReader(body), original), original}
				return nil
			}
			original.Close()
			resp.Body = io.NopCloser(bytes.NewReader(body))
			vary := map[string]string{}
			for _, value := range resp.Header.Values("Vary") {
				for _, h := range strings.Split(value, ",") {
					h = http.CanonicalHeaderKey(strings.TrimSpace(h))
					if h != "" {
						vary[h] = strings.Join(r.Header.Values(h), "\x00")
					}
				}
			}
			now := time.Now()
			if expires := freshnessStart.Add(ttl); expires.After(now) {
				s.cache.put(key, cacheEntry{App: route.App.Name, Status: resp.StatusCode, Header: resp.Header.Clone(), Body: body, Stored: now, Expires: expires, InitialAge: age + int64(now.Sub(freshnessStart).Seconds()), Vary: vary}, epoch)
			}
			return nil
		},
	}
	p.ServeHTTP(w, r)
}

func respondJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *tunnelServer) adminHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		apps := []map[string]any{}
		for _, v := range s.routes {
			apps = append(apps, map[string]any{"name": v.App.Name, "hostname": v.App.Hostname, "origin": v.App.URL, "cache": v.App.Cache, "ttl_seconds": v.App.TTL, "online": time.Now().Before(v.ActiveUntil)})
		}
		s.mu.RUnlock()
		respondJSON(w, 200, map[string]any{"version": version, "apps": apps, "cache": s.cache.stats(), "requests": s.requests.Load()})
	})
	m.HandleFunc("POST /sync", func(w http.ResponseWriter, r *http.Request) {
		var req syncRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req) != nil || len(req.Owner) != 64 || len(req.Apps) > 32 {
			http.Error(w, "invalid registration", 400)
			return
		}
		hosts, names := map[string]bool{}, map[string]bool{}
		for _, v := range req.Apps {
			if validateApp(v.App) != nil || v.Port < 1024 || v.Port > 65535 || len(v.Secret) != 64 || hosts[v.App.Hostname] || names[v.App.Name] {
				http.Error(w, "invalid app", 400)
				return
			}
			hosts[v.App.Hostname] = true
			names[v.App.Name] = true
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, v := range req.Apps {
			for _, old := range s.routes {
				if old.Owner != req.Owner && (old.App.Name == v.App.Name || old.App.Hostname == v.App.Hostname) {
					http.Error(w, "app name/hostname belongs to another client; remove it first", 409)
					return
				}
			}
		}
		next := make(map[string]registration, len(s.routes)+len(req.Apps))
		for k, v := range s.routes {
			if v.Owner != req.Owner {
				next[k] = v
			}
		}
		for _, v := range req.Apps {
			v.Owner = req.Owner
			v.ActiveUntil = time.Now().Add(45 * time.Second)
			next[v.App.Hostname] = v
		}
		// Heartbeats are memory-only; persist only changed app/port/key definitions.
		changed := len(next) != len(s.routes)
		for k, v := range next {
			old, ok := s.routes[k]
			a, b := old, v
			a.ActiveUntil = time.Time{}
			b.ActiveUntil = time.Time{}
			if !ok || a != b {
				changed = true
			}
		}
		if changed {
			saved := []registration{}
			for _, v := range next {
				v.ActiveUntil = time.Time{}
				saved = append(saved, v)
			}
			if err := atomicJSON(s.stateFile, saved); err != nil {
				http.Error(w, "cannot persist routes", 500)
				return
			}
			for _, old := range s.routes {
				if old.Owner == req.Owner && !names[old.App.Name] {
					s.cache.purge(old.App.Name)
				}
			}
		}
		s.routes = next
		respondJSON(w, 200, map[string]bool{"ok": true})
	})
	m.HandleFunc("POST /offline", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Owner string `json:"owner"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			http.Error(w, "invalid request", 400)
			return
		}
		s.mu.Lock()
		for k, v := range s.routes {
			if v.Owner == req.Owner {
				v.ActiveUntil = time.Time{}
				s.routes[k] = v
			}
		}
		s.mu.Unlock()
		respondJSON(w, 200, map[string]bool{"ok": true})
	})
	m.HandleFunc("POST /purge", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name string `json:"name"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			http.Error(w, "invalid request", 400)
			return
		}
		s.cache.purge(req.Name)
		respondJSON(w, 200, map[string]bool{"ok": true})
	})
	return m
}

func (s *tunnelServer) askHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ask" || r.Method != "GET" {
			http.NotFound(w, r)
			return
		}
		host := r.URL.Query().Get("domain")
		if !validateHost(host) {
			http.Error(w, "denied", 403)
			return
		}
		if _, ok := s.lookup(host); !ok {
			http.Error(w, "denied", 403)
			return
		}
		w.WriteHeader(200)
	})
}

func serve(ctx context.Context, dir, listen, ask string, cacheMB int64) error {
	for _, addr := range []string{listen, ask} {
		host, _, err := net.SplitHostPort(addr)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			return fmt.Errorf("listeners must use loopback IPs")
		}
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	// Prevent a second server from unlinking an active admin socket.
	sock := filepath.Join(dir, "control.sock")
	if conn, err := net.DialTimeout("unix", sock, time.Second); err == nil {
		conn.Close()
		return fmt.Errorf("server already running")
	}
	if err := os.Remove(sock); err != nil && !os.IsNotExist(err) {
		return err
	}
	s, err := newTunnelServer(dir, cacheMB)
	if err != nil {
		return err
	}
	u, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	defer u.Close()
	defer os.Remove(sock)
	if err = os.Chmod(sock, 0600); err != nil {
		return err
	}
	p, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	defer p.Close()
	a, err := net.Listen("tcp", ask)
	if err != nil {
		return err
	}
	defer a.Close()
	servers := []*http.Server{{Handler: s, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 64 << 10}, {Handler: s.askHandler(), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 8192}, {Handler: s.adminHandler(), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8192}}
	errCh := make(chan error, 3)
	for i, l := range []net.Listener{p, a, u} {
		go func(server *http.Server, ln net.Listener) { errCh <- server.Serve(ln) }(servers[i], l)
	}
	log.Printf("vps-tunnel %s listening on %s; cache limit %d MiB", version, listen, cacheMB)
	select {
	case <-ctx.Done():
	case err = <-errCh:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, server := range servers {
		_ = server.Shutdown(shutdown)
	}
	s.transport.CloseIdleConnections()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
