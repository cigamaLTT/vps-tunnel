package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const version = "0.1.0"

type App struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	Hostname   string `json:"hostname"`
	Cache      string `json:"cache"`
	TTL        int    `json:"ttl_seconds"`
	HostHeader string `json:"host_header,omitempty"`
}

type Config struct {
	Server       string `json:"server"`
	User         string `json:"user"`
	Identity     string `json:"identity"`
	KnownHosts   string `json:"known_hosts"`
	HostKeyAlias string `json:"host_key_alias,omitempty"`
	Domain       string `json:"domain"`
	RemoteSocket string `json:"remote_socket"`
	ClientID     string `json:"client_id"`
	Apps         []App  `json:"apps"`
}

var nameRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func randomID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
func homePath(s string) string {
	if strings.HasPrefix(s, "~/") {
		h, _ := os.UserHomeDir()
		return filepath.Join(h, s[2:])
	}
	return s
}
func configPath() string {
	if s := os.Getenv("VPS_TUNNEL_CONFIG"); s != "" {
		return s
	}
	d, _ := os.UserConfigDir()
	return filepath.Join(d, "vps-tunnel", "config.json")
}

func atomicJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".config-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(b, '\n')); err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func loadConfig() (Config, error) {
	var c Config
	b, err := os.ReadFile(configPath())
	if err != nil {
		return c, fmt.Errorf("read config: %w (run vps-tunnel init)", err)
	}
	if err = json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if c.Server == "" || c.User == "" || c.Identity == "" || c.KnownHosts == "" || c.Domain == "" || c.RemoteSocket == "" || c.ClientID == "" {
		return c, fmt.Errorf("incomplete config")
	}
	names, hosts := map[string]bool{}, map[string]bool{}
	for _, a := range c.Apps {
		if err := validateApp(a); err != nil {
			return c, err
		}
		if names[a.Name] || hosts[a.Hostname] {
			return c, fmt.Errorf("duplicate app name or hostname")
		}
		names[a.Name] = true
		hosts[a.Hostname] = true
	}
	return c, nil
}

func validateHost(h string) bool {
	if len(h) > 253 || !strings.Contains(h, ".") || h != strings.ToLower(h) {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if !nameRE.MatchString(label) {
			return false
		}
	}
	return net.ParseIP(h) == nil
}

func validateApp(a App) error {
	if !nameRE.MatchString(a.Name) || !validateHost(a.Hostname) {
		return fmt.Errorf("invalid app name/hostname: %q / %q", a.Name, a.Hostname)
	}
	u, err := url.Parse(a.URL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return fmt.Errorf("URL must be http(s)://host[:port][/base-path], without credentials, query or fragment")
	}
	if a.Cache != "auto" && a.Cache != "static" && a.Cache != "off" {
		return fmt.Errorf("cache must be auto, static or off")
	}
	if a.TTL < 1 || a.TTL > 86400 {
		return fmt.Errorf("TTL must be 1..86400 seconds")
	}
	if strings.ContainsAny(a.HostHeader, "\r\n /\\") {
		return fmt.Errorf("invalid Host header")
	}
	return nil
}
