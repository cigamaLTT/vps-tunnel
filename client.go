package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func dialSSH(ctx context.Context, c Config) (*ssh.Client, error) {
	b, err := os.ReadFile(homePath(c.Identity))
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("parse SSH key: %w", err)
	}
	verify, err := knownhosts.New(homePath(c.KnownHosts))
	if err != nil {
		return nil, err
	}
	address := c.Server
	if !strings.Contains(address, ":") {
		address = net.JoinHostPort(address, "22")
	}
	callback := verify
	if c.HostKeyAlias != "" {
		callback = func(_ string, remote net.Addr, key ssh.PublicKey) error {
			return verify(net.JoinHostPort(c.HostKeyAlias, "22"), remote, key)
		}
	}
	d := net.Dialer{Timeout: 15 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	// Negotiate a key type actually pinned for this host. Otherwise Go's preferred
	// RSA key can be selected even when OpenSSH has pinned only the Ed25519 key.
	algorithms, err := pinnedAlgorithms(callback, address, conn.RemoteAddr(), signer.PublicKey())
	if err != nil {
		conn.Close()
		return nil, err
	}
	cc, chans, requests, err := ssh.NewClientConn(conn, address, &ssh.ClientConfig{User: c.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: callback, HostKeyAlgorithms: algorithms, Timeout: 15 * time.Second})
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(cc, chans, requests), nil
}

func pinnedAlgorithms(verify ssh.HostKeyCallback, address string, remote net.Addr, probe ssh.PublicKey) ([]string, error) {
	err := verify(address, remote, probe)
	keys := []ssh.PublicKey{}
	if err == nil {
		keys = append(keys, probe)
	} else {
		var keyError *knownhosts.KeyError
		if !errors.As(err, &keyError) || len(keyError.Want) == 0 {
			return nil, err
		}
		for _, k := range keyError.Want {
			keys = append(keys, k.Key)
		}
	}
	algorithms := []string{}
	seen := map[string]bool{}
	for _, k := range keys {
		types := []string{k.Type()}
		if k.Type() == ssh.KeyAlgoRSA {
			types = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
		}
		for _, typ := range types {
			if !seen[typ] {
				algorithms = append(algorithms, typ)
				seen[typ] = true
			}
		}
	}
	return algorithms, nil
}

func remoteControl(ctx context.Context, client *ssh.Client, c Config, method, path string, body any) ([]byte, error) {
	var data []byte
	var err error
	if body != nil {
		data, err = json.Marshal(body)
		if err != nil {
			return nil, err
		}
	}
	t := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return client.DialContext(ctx, "unix", c.RemoteSocket)
	}, DisableKeepAlives: true}
	defer t.CloseIdleConnections()
	h := http.Client{Transport: t, Timeout: 12 * time.Second}
	req, err := http.NewRequestWithContext(ctx, method, "http://tunnel"+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("server %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return b, nil
}

type originTunnel struct {
	app       App
	reg       registration
	server    *http.Server
	listener  net.Listener
	transport *http.Transport
}

func (t *originTunnel) close() {
	_ = t.server.Close()
	_ = t.listener.Close()
	t.transport.CloseIdleConnections()
}

func originHandler(a App, secret string, transport http.RoundTripper) http.Handler {
	target, _ := url.Parse(a.URL)
	p := &httputil.ReverseProxy{Transport: transport, FlushInterval: -1, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(target)
		pr.Out.Host = pr.In.Host
		if a.HostHeader != "" {
			pr.Out.Host = a.HostHeader
		}
		for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host"} {
			if v := pr.In.Header.Get(h); v != "" {
				pr.Out.Header.Set(h, v)
			}
		}
		pr.Out.Header.Del("X-Vps-Tunnel-Key")
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "Local app is unavailable.", 502)
	}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Vps-Tunnel-Key")), []byte(secret)) != 1 {
			http.Error(w, "forbidden", 403)
			return
		}
		p.ServeHTTP(w, r)
	})
}

func startOrigin(client *ssh.Client, a App) (*originTunnel, error) {
	l, err := client.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	_, p, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		l.Close()
		return nil, err
	}
	var port int
	if _, err = fmt.Sscan(p, &port); err != nil {
		l.Close()
		return nil, err
	}
	secret := randomID()
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = 30 * time.Second
	t.DisableCompression = true
	t.MaxResponseHeaderBytes = 64 << 10
	t.MaxIdleConnsPerHost = 8
	s := &http.Server{Handler: originHandler(a, secret, t), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 64 << 10}
	r := &originTunnel{a, registration{App: a, Port: port, Secret: secret}, s, l, t}
	go func() {
		if err := s.Serve(l); err != nil && err != http.ErrServerClosed {
			log.Printf("app %s listener closed: %v", a.Name, err)
		}
	}()
	return r, nil
}

func runConnected(ctx context.Context, c Config, quick bool) error {
	client, err := dialSSH(ctx, c)
	if err != nil {
		return err
	}
	defer client.Close()
	tunnels := map[string]*originTunnel{}
	defer func() {
		for _, t := range tunnels {
			t.close()
		}
	}()
	done := make(chan error, 1)
	go func() { done <- client.Wait() }()
	connectionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Closing the connection interrupts a stuck SSH global request or remote listener.
	go func() {
		select {
		case <-connectionCtx.Done():
			client.Close()
		}
	}()
	var keepalive sync.WaitGroup
	keepalive.Add(1)
	go func() {
		defer keepalive.Done()
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-connectionCtx.Done():
				return
			case <-ticker.C:
				result := make(chan error, 1)
				go func() { _, _, e := client.SendRequest("keepalive@openssh.com", true, nil); result <- e }()
				select {
				case e := <-result:
					if e != nil {
						client.Close()
						return
					}
				case <-time.After(10 * time.Second):
					client.Close()
					return
				case <-connectionCtx.Done():
					return
				}
			}
		}
	}()
	// Defer ordering: cancel before joining the keepalive goroutine.
	defer func() { cancel(); client.Close(); keepalive.Wait() }()
	reconcile := func() error {
		if !quick {
			fresh, e := loadConfig()
			if e != nil {
				log.Printf("config unchanged: %v", e)
			} else {
				if fresh.Server != c.Server || fresh.User != c.User || fresh.Identity != c.Identity || fresh.KnownHosts != c.KnownHosts || fresh.HostKeyAlias != c.HostKeyAlias || fresh.RemoteSocket != c.RemoteSocket || fresh.ClientID != c.ClientID {
					return fmt.Errorf("SSH settings changed; reconnecting")
				}
				c = fresh
			}
		}
		desired := map[string]App{}
		for _, a := range c.Apps {
			desired[a.Name] = a
		}
		for name, t := range tunnels {
			if a, ok := desired[name]; !ok || a != t.app {
				t.close()
				delete(tunnels, name)
			}
		}
		for _, a := range c.Apps {
			if _, ok := tunnels[a.Name]; !ok {
				t, e := startOrigin(client, a)
				if e != nil {
					return e
				}
				tunnels[a.Name] = t
				log.Printf("%s -> %s (cache=%s)", "https://"+a.Hostname, a.URL, a.Cache)
			}
		}
		req := syncRequest{Owner: c.ClientID, Apps: []registration{}}
		for _, t := range tunnels {
			req.Apps = append(req.Apps, t.reg)
		}
		_, e := remoteControl(connectionCtx, client, c, "POST", "/sync", req)
		return e
	}
	if err = reconcile(); err != nil {
		return err
	}
	log.Printf("connected to %s; %d app(s)", c.Server, len(tunnels))
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	lastSync := time.Now()
	lastConfig, _ := json.Marshal(c.Apps)
	for {
		select {
		case <-ctx.Done():
			offlineCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			_, _ = remoteControl(offlineCtx, client, c, "POST", "/offline", map[string]string{"owner": c.ClientID})
			return nil
		case err := <-done:
			if err == nil {
				err = fmt.Errorf("SSH disconnected")
			}
			return err
		case <-ticker.C:
			changed := false
			if !quick {
				if fresh, e := loadConfig(); e == nil {
					b, _ := json.Marshal(fresh.Apps)
					changed = !bytes.Equal(b, lastConfig)
				}
			}
			if changed || time.Since(lastSync) > 10*time.Second {
				if e := reconcile(); e != nil {
					return e
				}
				lastConfig, _ = json.Marshal(c.Apps)
				lastSync = time.Now()
			}
		}
	}
}

func runClient(ctx context.Context, quick *App) error {
	delay := time.Second
	var quickID string
	if quick != nil {
		quickID = randomID()
		defer func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if c, err := loadConfig(); err == nil {
				if client, err := dialSSH(cleanupCtx, c); err == nil {
					defer client.Close()
					_, err = remoteControl(cleanupCtx, client, c, "POST", "/sync", syncRequest{Owner: quickID, Apps: []registration{}})
					if err != nil {
						log.Printf("temporary route cleanup: %v", err)
					}
				}
			}
		}()
	}
	for ctx.Err() == nil {
		c, err := loadConfig()
		if err != nil {
			return err
		}
		if quick != nil {
			c.Apps = []App{*quick}
			c.ClientID = quickID
		}
		started := time.Now()
		err = runConnected(ctx, c, quick != nil)
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(started) > time.Minute {
			delay = time.Second
		}
		log.Printf("connection lost: %v; retry in %s", err, delay)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
		if delay < 30*time.Second {
			delay *= 2
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
		}
	}
	return nil
}
