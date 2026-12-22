package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"
	"time"
)

func appFlags(args []string, name, domain string) (App, error) {
	f := flag.NewFlagSet("app", flag.ContinueOnError)
	a := App{Name: name}
	f.StringVar(&a.URL, "url", "", "local app URL, e.g. http://localhost:3000")
	f.StringVar(&a.Hostname, "hostname", name+"."+domain, "public hostname; point DNS to the VPS")
	f.StringVar(&a.Cache, "cache", "auto", "auto | static | off")
	ttl := f.Duration("ttl", 5*time.Minute, "fallback cache TTL for static files (maximum 24h)")
	f.StringVar(&a.HostHeader, "host-header", "", "override origin Host header for dev servers")
	if err := f.Parse(args); err != nil {
		return a, err
	}
	a.TTL = int(ttl.Seconds())
	if f.NArg() != 0 {
		return a, fmt.Errorf("unexpected argument %q", f.Arg(0))
	}
	return a, validateApp(a)
}

func command(ctx context.Context, args []string) error {
	if len(args) == 0 {
		usage()
		return nil
	}
	switch args[0] {
	case "help", "--help", "-h":
		usage()
		return nil
	case "version", "--version":
		fmt.Println(version)
		return nil
	case "serve":
		f := flag.NewFlagSet("serve", flag.ContinueOnError)
		h, _ := os.UserHomeDir()
		dir := f.String("state-dir", filepath.Join(h, ".local/share/vps-tunnel"), "private state/cache directory")
		listen := f.String("listen", "127.0.0.1:18765", "loopback proxy address")
		ask := f.String("ask-listen", "127.0.0.1:18764", "loopback TLS permission address")
		mb := f.Int64("cache-mb", 256, "total disk cache limit in MiB")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		return serve(ctx, *dir, *listen, *ask, *mb)
	case "init":
		if _, err := os.Stat(configPath()); err == nil {
			return fmt.Errorf("config already exists at %s; edit it instead", configPath())
		}
		f := flag.NewFlagSet("init", flag.ContinueOnError)
		c := Config{ClientID: randomID(), Apps: []App{}}
		f.StringVar(&c.Server, "server", "", "VPS IP or host:port")
		f.StringVar(&c.User, "user", "", "SSH user")
		f.StringVar(&c.Identity, "identity", "~/.ssh/id_ed25519", "SSH private key")
		f.StringVar(&c.KnownHosts, "known-hosts", "~/.ssh/known_hosts", "pinned known_hosts file")
		f.StringVar(&c.HostKeyAlias, "host-key-alias", "", "SSH host-key alias")
		f.StringVar(&c.Domain, "domain", "", "base domain for app hostnames")
		f.StringVar(&c.RemoteSocket, "remote-socket", "", "absolute server control.sock path")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if c.Server == "" || c.User == "" || !validateHost(c.Domain) || !filepath.IsAbs(c.RemoteSocket) {
			return fmt.Errorf("server, user, valid domain and absolute remote-socket are required")
		}
		if err := atomicJSON(configPath(), c); err != nil {
			return err
		}
		fmt.Println("Config:", configPath())
		return nil
	case "add":
		if len(args) < 2 {
			return fmt.Errorf("usage: vps-tunnel add NAME --url http://localhost:3000")
		}
		c, err := loadConfig()
		if err != nil {
			return err
		}
		a, err := appFlags(args[2:], args[1], c.Domain)
		if err != nil {
			return err
		}
		updated := false
		for i, old := range c.Apps {
			if old.Name == a.Name {
				c.Apps[i] = a
				updated = true
			} else if old.Hostname == a.Hostname {
				return fmt.Errorf("hostname already used by %s", old.Name)
			}
		}
		if !updated {
			if len(c.Apps) >= 32 {
				return fmt.Errorf("maximum 32 apps")
			}
			c.Apps = append(c.Apps, a)
		}
		if err = atomicJSON(configPath(), c); err != nil {
			return err
		}
		fmt.Printf("%s -> %s\nhttps://%s\nClient service applies changes within 2 seconds.\n", a.Name, a.URL, a.Hostname)
		return nil
	case "remove":
		if len(args) != 2 {
			return fmt.Errorf("usage: vps-tunnel remove NAME")
		}
		c, err := loadConfig()
		if err != nil {
			return err
		}
		apps := []App{}
		for _, a := range c.Apps {
			if a.Name != args[1] {
				apps = append(apps, a)
			}
		}
		if len(apps) == len(c.Apps) {
			return fmt.Errorf("app not found")
		}
		c.Apps = apps
		if err = atomicJSON(configPath(), c); err != nil {
			return err
		}
		fmt.Println("Removed", args[1])
		return nil
	case "list":
		c, err := loadConfig()
		if err != nil {
			return err
		}
		sort.Slice(c.Apps, func(i, j int) bool { return c.Apps[i].Name < c.Apps[j].Name })
		if len(c.Apps) == 0 {
			fmt.Println("No apps. Add one with: vps-tunnel add NAME --url http://localhost:3000")
		}
		for _, a := range c.Apps {
			fmt.Printf("%-16s %-30s https://%s cache=%s\n", a.Name, a.URL, a.Hostname, a.Cache)
		}
		return nil
	case "run":
		return runClient(ctx, nil)
	case "up":
		c, err := loadConfig()
		if err != nil {
			return err
		}
		a, err := appFlags(args[1:], "app-"+randomID()[:8], c.Domain)
		if err != nil {
			return err
		}
		fmt.Printf("https://%s\nCtrl+C stops this temporary tunnel.\n", a.Hostname)
		defer func() {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			client, e := dialSSH(cleanCtx, c)
			if e == nil {
				defer client.Close()
				_, _ = remoteControl(cleanCtx, client, c, "POST", "/purge", map[string]string{"name": a.Name})
			}
		}()
		return runClient(ctx, &a)
	case "status", "purge":
		c, err := loadConfig()
		if err != nil {
			return err
		}
		client, err := dialSSH(ctx, c)
		if err != nil {
			return err
		}
		defer client.Close()
		path, method := "/status", "GET"
		var body any
		if args[0] == "purge" {
			if len(args) > 2 {
				return fmt.Errorf("usage: vps-tunnel purge [NAME]")
			}
			name := ""
			if len(args) == 2 {
				name = args[1]
			}
			path, method, body = "/purge", "POST", map[string]string{"name": name}
		}
		b, err := remoteControl(ctx, client, c, method, path, body)
		if err != nil {
			return err
		}
		var value any
		if json.Unmarshal(b, &value) == nil {
			out, _ := json.MarshalIndent(value, "", "  ")
			fmt.Println(string(out))
		} else {
			fmt.Print(string(b))
		}
		return nil
	case "start", "stop", "restart", "logs":
		var c *exec.Cmd
		if args[0] == "logs" {
			c = exec.CommandContext(ctx, "journalctl", "--user", "-u", "vps-tunnel-client", "-f")
		} else {
			c = exec.CommandContext(ctx, "systemctl", "--user", args[0], "vps-tunnel-client")
		}
		c.Stdin = os.Stdin
		c.Stdout = os.Stdout
		c.Stderr = os.Stderr
		return c.Run()
	default:
		return fmt.Errorf("unknown command %q; run vps-tunnel help", args[0])
	}
}

func usage() {
	fmt.Print(`vps-tunnel — publish local HTTP/HTTPS apps through your VPS

  add NAME --url URL [--hostname HOST] [--cache auto|static|off] [--ttl 5m]
      [--host-header localhost:3000]     Add/update a persistent app
  remove NAME                          Remove a persistent app
  list                                 Show configured apps
  status                               Show live routes and VPS cache statistics
  purge [NAME]                         Clear one app's cache, or all caches
  up --url URL [--hostname HOST]        Temporary tunnel until Ctrl+C
  start | stop | restart | logs         Manage the installed client service
  run                                  Run client in foreground; reconnect automatically
  init --help                          Configure SSH, domain and server socket
  serve --help                         Run the VPS relay and disk cache

Cache: auto respects origin freshness headers and caches static assets by TTL.
Cookies, Authorization, private/no-store responses, SSE and WebSockets bypass cache.
Custom hostnames need DNS pointing to the VPS. HTTPS is provided by Caddy.
`)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := command(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "vps-tunnel:", err)
		os.Exit(1)
	}
}
