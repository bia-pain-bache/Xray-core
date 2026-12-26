package ssh_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"golang.org/x/crypto/ssh"

	_ "github.com/xtls/xray-core/main/distro/all"
)

// server is an SSH server on localhost with password "secret"; every channel echoes.
func server(t *testing.T) (port int, fingerprint string) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if string(p) != "secret" {
			return nil, fmt.Errorf("denied")
		}
		return nil, nil
	}}
	config.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, channels, requests, err := ssh.NewServerConn(conn, config)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(requests)
				for c := range channels {
					ch, reqs, err := c.Accept()
					if err != nil {
						return
					}
					go ssh.DiscardRequests(reqs)
					go func() {
						defer ch.Close()
						io.Copy(ch, ch)
					}()
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, ssh.FingerprintSHA256(signer.PublicKey())
}

func start(t *testing.T, port int, password, hostKey string) *core.Instance {
	var c conf.Config
	raw := `{"outbounds":[{"tag":"proxy","protocol":"ssh","settings":{"address":"127.0.0.1","port":` + strconv.Itoa(port) +
		`,"user":"u","password":"` + password + `","hostKey":"` + hostKey + `"}}]}`
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	pb, err := c.Build()
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(pb)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	return instance
}

func echo(t *testing.T, instance *core.Instance) error {
	conn, err := core.Dial(context.Background(), instance, xnet.TCPDestination(xnet.DomainAddress("example.com"), 80))
	if err != nil {
		return err
	}
	defer conn.Close()
	done := make(chan error, 1)
	got := make([]byte, 5)
	go func() {
		if _, err := conn.Write([]byte("hello")); err != nil {
			done <- err
			return
		}
		_, err := io.ReadFull(conn, got)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil && string(got) != "hello" {
			t.Fatalf("echo: %q", got)
		}
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("echo timed out")
		return nil
	}
}

func TestEchoThroughSSH(t *testing.T) {
	port, fingerprint := server(t)
	for _, hostKey := range []string{"", fingerprint} {
		instance := start(t, port, "secret", hostKey)
		for range 2 {
			if err := echo(t, instance); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestRejected(t *testing.T) {
	port, _ := server(t)
	if echo(t, start(t, port, "nope", "")) == nil {
		t.Fatal("connected with a wrong password")
	}
	if echo(t, start(t, port, "secret", "SHA256:other")) == nil {
		t.Fatal("connected to a server with another host key")
	}
}
