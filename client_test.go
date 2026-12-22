package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestSSHPinnedEd25519AndHostKeyAlias(t *testing.T) {
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	edSigner, _ := ssh.NewSignerFromKey(hostKey)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner, _ := ssh.NewSignerFromKey(rsaKey)
	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(clientKey)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "identity")
	hostsPath := filepath.Join(dir, "known_hosts")
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(hostsPath, []byte(knownhosts.Line([]string{"compute.test"}, edSigner.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverConfig := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	serverConfig.AddHostKey(rsaSigner)
	serverConfig.AddHostKey(edSigner)
	done := make(chan error, 1)
	go func() {
		conn, e := ln.Accept()
		if e != nil {
			done <- e
			return
		}
		sc, chans, requests, e := ssh.NewServerConn(conn, serverConfig)
		if e != nil {
			done <- e
			return
		}
		go ssh.DiscardRequests(requests)
		go func() {
			for c := range chans {
				_ = c.Reject(ssh.Prohibited, "test")
			}
		}()
		done <- sc.Wait()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := dialSSH(ctx, Config{Server: ln.Addr().String(), User: "test", Identity: keyPath, KnownHosts: hostsPath, HostKeyAlias: "compute.test"})
	if err != nil {
		t.Fatal(err)
	}
	client.Close()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("SSH connection did not close")
	}
	callback, _ := knownhosts.New(hostsPath)
	if _, err = pinnedAlgorithms(callback, "unknown.test:22", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}, rsaSigner.PublicKey()); err == nil {
		t.Fatal("unknown host accepted")
	}
}
