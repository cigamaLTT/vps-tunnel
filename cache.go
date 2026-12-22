package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type cacheEntry struct {
	App        string
	Status     int
	Header     http.Header
	Body       []byte
	Stored     time.Time
	Expires    time.Time
	InitialAge int64
	Vary       map[string]string
}
type cacheIndex struct {
	App  string
	Size int64
	Used time.Time
}
type diskCache struct {
	mu                sync.Mutex
	dir               string
	max, object, used int64
	index             map[string]cacheIndex
	generation        map[string]uint64
	Hits, Misses      atomic.Int64
	slots             chan struct{}
}

func newCache(dir string, max, object int64) (*diskCache, error) {
	if max < 1 || object < 1 || object > max {
		return nil, fmt.Errorf("invalid cache size")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	c := &diskCache{dir: dir, max: max, object: object, index: map[string]cacheIndex{}, generation: map[string]uint64{}, slots: make(chan struct{}, 4)}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if !f.Type().IsRegular() || !strings.HasSuffix(f.Name(), ".cache") {
			continue
		}
		info, err := f.Info()
		if err != nil {
			continue
		}
		var entry cacheEntry
		file, err := os.Open(filepath.Join(dir, f.Name()))
		if err != nil {
			continue
		}
		if info.Size() <= object+(256<<10) {
			err = gob.NewDecoder(io.LimitReader(file, object+(256<<10))).Decode(&entry)
		} else {
			err = fmt.Errorf("oversized")
		}
		file.Close()
		if err != nil || !entry.Expires.After(time.Now()) {
			os.Remove(filepath.Join(dir, f.Name()))
			continue
		}
		c.index[f.Name()] = cacheIndex{entry.App, info.Size(), info.ModTime()}
		c.used += info.Size()
	}
	c.evict(0)
	return c, nil
}

func cacheKey(a App, r *http.Request) string {
	// Include origin and policy, so changing an app never reuses its previous origin's data.
	s := fmt.Sprintf("%s\n%s\n%s\n%s\n%d\n%s\n%s\n%s\n%s", a.Name, a.URL, a.Hostname, a.Cache, a.TTL, a.HostHeader, r.Host, r.URL.RequestURI(), r.Header.Get("Accept-Encoding"))
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:]) + ".cache"
}

func requestCacheable(r *http.Request) bool {
	if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Range")) != 0 || len(r.Header.Values("Upgrade")) != 0 {
		return false
	}
	for k := range r.Header {
		if strings.HasPrefix(strings.ToLower(k), "if-") {
			return false
		}
	}
	cc := directives(strings.Join(r.Header.Values("Cache-Control"), ","))
	_, nc := cc["no-cache"]
	_, ns := cc["no-store"]
	if _, ok := cc["max-age"]; ok {
		return false
	}
	if _, ok := cc["min-fresh"]; ok {
		return false
	}
	if _, ok := cc["max-stale"]; ok {
		return false
	}
	return !nc && !ns && !strings.Contains(strings.ToLower(strings.Join(r.Header.Values("Pragma"), ",")), "no-cache")
}

func directives(s string) map[string]string {
	m := map[string]string{}
	for _, p := range strings.Split(s, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		m[strings.ToLower(k)] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return m
}

func cacheLifetime(a App, r *http.Request, resp *http.Response) (time.Duration, int64, bool) {
	if a.Cache == "off" || !requestCacheable(r) || resp.StatusCode != 200 || len(resp.Header.Values("Set-Cookie")) != 0 {
		return 0, 0, false
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		return 0, 0, false
	}
	cc := directives(strings.Join(resp.Header.Values("Cache-Control"), ","))
	for _, k := range []string{"no-store", "private", "no-cache"} {
		if _, ok := cc[k]; ok {
			return 0, 0, false
		}
	}
	for _, v := range resp.Header.Values("Vary") {
		for _, h := range strings.Split(v, ",") {
			h = strings.TrimSpace(h)
			if h == "*" || strings.EqualFold(h, "Cookie") || strings.EqualFold(h, "Authorization") {
				return 0, 0, false
			}
		}
	}
	static := false
	for _, ext := range []string{".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".wasm"} {
		if strings.HasSuffix(strings.ToLower(r.URL.Path), ext) {
			static = true
			break
		}
	}
	if a.Cache == "static" && !static {
		return 0, 0, false
	}
	seconds := int64(0)
	if v, ok := cc["s-maxage"]; ok {
		seconds, _ = strconv.ParseInt(v, 10, 64)
	} else if v, ok := cc["max-age"]; ok {
		seconds, _ = strconv.ParseInt(v, 10, 64)
	} else if exp, err := http.ParseTime(resp.Header.Get("Expires")); err == nil {
		date, err := http.ParseTime(resp.Header.Get("Date"))
		if err != nil {
			date = time.Now()
		}
		seconds = int64(exp.Sub(date).Seconds())
	} else if static {
		seconds = int64(a.TTL)
	}
	if seconds <= 0 {
		return 0, 0, false
	}
	if seconds > 86400 {
		seconds = 86400
	}
	age, _ := strconv.ParseInt(resp.Header.Get("Age"), 10, 64)
	if age < 0 {
		age = 0
	}
	if date, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		apparent := int64(time.Since(date).Seconds())
		if apparent > age {
			age = apparent
		}
	}
	if age >= seconds {
		return 0, 0, false
	}
	return time.Duration(seconds-age) * time.Second, age, true
}

func (c *diskCache) remove(key string) {
	if v, ok := c.index[key]; ok {
		os.Remove(filepath.Join(c.dir, key))
		c.used -= v.Size
		delete(c.index, key)
	}
}
func (c *diskCache) evict(incoming int64) {
	if c.used+incoming <= c.max {
		return
	}
	type item struct {
		key  string
		used time.Time
	}
	items := []item{}
	for k, v := range c.index {
		items = append(items, item{k, v.Used})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].used.Before(items[j].used) })
	for _, v := range items {
		c.remove(v.key)
		if c.used+incoming <= c.max {
			break
		}
	}
}
func (c *diskCache) get(key string, r *http.Request) *cacheEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.index[key]
	if !ok {
		c.Misses.Add(1)
		return nil
	}
	f, err := os.Open(filepath.Join(c.dir, key))
	if err != nil {
		c.remove(key)
		c.Misses.Add(1)
		return nil
	}
	defer f.Close()
	var e cacheEntry
	if err = gob.NewDecoder(io.LimitReader(f, c.object+(256<<10))).Decode(&e); err != nil || !e.Expires.After(time.Now()) {
		c.remove(key)
		c.Misses.Add(1)
		return nil
	}
	for h, value := range e.Vary {
		if strings.Join(r.Header.Values(h), "\x00") != value {
			c.Misses.Add(1)
			return nil
		}
	}
	v.Used = time.Now()
	c.index[key] = v
	c.Hits.Add(1)
	return &e
}
func (c *diskCache) epoch(app string) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := c.generation[app]
	c.generation[app] = v
	return v
}

func (c *diskCache) put(key string, e cacheEntry, expected ...uint64) {
	var b bytes.Buffer
	if gob.NewEncoder(&b).Encode(e) != nil || int64(b.Len()) > c.max {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(expected) != 0 && expected[0] != c.generation[e.App] {
		return
	}
	f, err := os.CreateTemp(c.dir, ".entry-*")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b.Bytes())
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		return
	}
	c.remove(key)
	c.evict(int64(b.Len()))
	if os.Rename(f.Name(), filepath.Join(c.dir, key)) == nil {
		c.index[key] = cacheIndex{e.App, int64(b.Len()), time.Now()}
		c.used += int64(b.Len())
	}
}
func (c *diskCache) purge(app string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if app == "" {
		for name := range c.generation {
			c.generation[name]++
		}
	} else {
		c.generation[app]++
	}
	for k, v := range c.index {
		if app == "" || app == v.App {
			c.remove(k)
		}
	}
}
func (c *diskCache) stats() map[string]int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return map[string]int64{"bytes": c.used, "max_bytes": c.max, "entries": int64(len(c.index)), "hits": c.Hits.Load(), "misses": c.Misses.Load()}
}

func writeCached(w http.ResponseWriter, e *cacheEntry) {
	for k, vs := range e.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Age", strconv.FormatInt(e.InitialAge+int64(time.Since(e.Stored).Seconds()), 10))
	w.Header().Set("X-Vps-Tunnel-Cache", "HIT")
	w.WriteHeader(e.Status)
	_, _ = w.Write(e.Body)
}

type joinedBody struct {
	io.Reader
	io.Closer
}
