// Package ssh is an outbound that carries TCP over one shared SSH connection (direct-tcpip).
package ssh

import (
	"context"
	"crypto/x509"
	go_errors "errors"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core/runtime"
	"golang.org/x/crypto/ssh"
)

const (
	connectTimeout   = 20 * time.Second
	keepAliveTimeout = 10 * time.Second
	// retryInterval: how long a failed connection attempt is reported to new requests
	// before the next one dials again.
	retryInterval = time.Second
)

// Client is an SSH outbound. It connects on first use and again after the connection drops.
type Client struct {
	parent        *proxyman.Handler
	server        *protocol.ServerSpec
	policyManager *policy.Instance
	config        *ClientConfig
	auth          []ssh.AuthMethod

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	client  *ssh.Client
	pending *attempt
	last    *attempt
	lastAt  time.Time
	// fatal is set by wrong credentials or a changed host key: retrying won't help.
	fatal   error
	hostKey string
}

// attempt is one connection attempt; client and err are set before done is closed.
type attempt struct {
	done   chan struct{}
	client *ssh.Client
	err    error
}

// errAuth: wrong credentials or host key.
type errAuth struct{ error }

// NewClient creates an SSH outbound from config.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if config.Server == nil {
		return nil, errors.New("no target server found")
	}
	server, err := protocol.NewServerSpecFromPB(config.Server)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}
	if config.User == "" {
		return nil, errors.New("SSH: the username is required")
	}
	auth, err := authMethods(config)
	if err != nil {
		return nil, err
	}
	c := &Client{
		parent:        proxyman.FromContext(ctx),
		server:        server,
		policyManager: runtime.MustFromContext(ctx).Policy,
		config:        config,
		auth:          auth,
		hostKey:       config.HostKey,
	}
	c.ctx, c.cancel = context.WithCancel(ctx)
	return c, nil
}

func authMethods(config *ClientConfig) ([]ssh.AuthMethod, error) {
	var auth []ssh.AuthMethod
	if config.PrivateKey != "" {
		signer, err := parseKey(config.PrivateKey, config.Passphrase)
		if err != nil {
			return nil, err
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if password := config.Password; password != "" {
		auth = append(auth,
			ssh.Password(password),
			// Many servers ask for the password as keyboard-interactive.
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = password
				}
				return answers, nil
			}))
	}
	if len(auth) == 0 {
		return nil, errors.New("SSH: a password or private key is required")
	}
	return auth, nil
}

// parseKey reads a PEM / OpenSSH private key, decrypting it with passphrase if it's encrypted.
func parseKey(key, passphrase string) (ssh.Signer, error) {
	var signer ssh.Signer
	var err error
	if passphrase != "" {
		signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(key), []byte(passphrase))
	} else {
		signer, err = ssh.ParsePrivateKey([]byte(key))
	}
	if err == nil {
		return signer, nil
	}
	var missing *ssh.PassphraseMissingError
	k := strings.TrimSpace(key)
	switch {
	case go_errors.As(err, &missing):
		return nil, errors.New("the private key is encrypted: set its passphrase")
	case go_errors.Is(err, x509.IncorrectPasswordError) || strings.Contains(err.Error(), "decryption password incorrect"):
		return nil, errors.New("wrong passphrase for the private key")
	case strings.Contains(k, "PuTTY-User-Key-File"):
		return nil, errors.New("PuTTY (.ppk) keys aren't supported: in PuTTYgen, export it as an OpenSSH key")
	case strings.HasPrefix(k, "ssh-") || strings.HasPrefix(k, "ecdsa-"):
		return nil, errors.New("that is a public key: paste the private key")
	case strings.Contains(err.Error(), "no key found"):
		return nil, errors.New("the private key isn't valid: paste the whole key, with its BEGIN and END lines")
	}
	return nil, errors.New("the private key can't be read: check that it is complete and unchanged").Base(err)
}

// Name implements proxy.Outbound.
func (c *Client) Name() string {
	return "ssh"
}

// Process implements proxy.Outbound.
func (c *Client) Process(ctx context.Context, link *buf.Link) error {
	ob := session.OutboundFromContext(ctx)
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}
	if ob.Target.Network != net.Network_TCP {
		return errors.New("SSH carries TCP only")
	}

	client, err := c.connect(ctx)
	if err != nil {
		return errors.New("failed to connect to the SSH server").Base(err)
	}
	p := c.policyManager.ForLevel(c.config.UserLevel)

	dialCtx, dialCancel := context.WithTimeout(ctx, connectTimeout)
	conn, err := client.DialContext(dialCtx, "tcp", ob.Target.NetAddr())
	dialCancel()
	if err != nil {
		return errors.New("failed to open a channel to ", ob.Target).Base(err)
	}
	defer conn.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, cancel, p.Timeouts.ConnectionIdle)

	requestFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		if err := buf.Copy(link.Reader, buf.NewWriter(conn), buf.UpdateActivity(timer)); err != nil {
			return err
		}
		if w, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = w.CloseWrite()
		}
		return nil
	}
	responseFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		return buf.Copy(buf.NewReader(conn), link.Writer, buf.UpdateActivity(timer))
	}

	if err := task.Run(ctx, requestFunc, task.OnSuccess(responseFunc, task.Close(link.Writer))); err != nil {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		return errors.New("connection ends").Base(err)
	}
	return nil
}

// connect returns the shared client, joining or starting a connection attempt if there is none.
func (c *Client) connect(ctx context.Context) (*ssh.Client, error) {
	c.mu.Lock()
	switch {
	case c.ctx.Err() != nil:
		c.mu.Unlock()
		return nil, errors.New("SSH outbound is closed")
	case c.fatal != nil:
		err := c.fatal
		c.mu.Unlock()
		return nil, err
	case c.client != nil:
		client := c.client
		c.mu.Unlock()
		return client, nil
	}
	a := c.pending
	if a == nil {
		if c.last != nil && time.Since(c.lastAt) < retryInterval {
			err := c.last.err
			c.mu.Unlock()
			return nil, err
		}
		a = &attempt{done: make(chan struct{})}
		c.pending = a
		// The attempt is shared, so one request going away must not cancel it.
		go c.run(context.WithoutCancel(ctx), a)
	}
	c.mu.Unlock()

	select {
	case <-a.done:
		return a.client, a.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) run(ctx context.Context, a *attempt) {
	a.client, a.err = c.dial(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(a.done)
	c.pending = nil
	if a.err != nil {
		c.last, c.lastAt = a, time.Now()
		var auth errAuth
		if go_errors.As(a.err, &auth) {
			c.fatal = a.err
		}
		errors.LogWarningInner(ctx, a.err, "SSH: failed to connect to ", c.server.Destination)
		return
	}
	// Checked under the lock, so a client that connects during Close is not left running.
	if c.ctx.Err() != nil {
		a.client.Close()
		a.client, a.err = nil, errors.New("SSH outbound is closed")
		return
	}
	c.last = nil
	c.client = a.client
	errors.LogInfo(ctx, "SSH: connected to ", c.server.Destination)
	go c.watch(a.client)
}

// dial opens the transport connection (with the outbound's streamSettings) and handshakes.
func (c *Client) dial(ctx context.Context) (*ssh.Client, error) {
	// Transports may tie the connection to ctx, so it is cancelled only on failure.
	ctx, cancel := context.WithCancel(ctx)
	stopClose := context.AfterFunc(c.ctx, cancel)
	timeout := time.AfterFunc(connectTimeout, cancel)
	defer timeout.Stop()

	raw, err := c.parent.Transport.Dial(ctx, c.server.Destination)
	if err != nil {
		stopClose()
		cancel()
		return nil, err
	}
	conn := c.parent.WrapStatConn(raw)
	// Abort a handshake with a peer that accepts the connection and then says nothing.
	stopHandshake := context.AfterFunc(ctx, func() { conn.Close() })

	addr := c.server.Destination.NetAddr()
	sshConn, channels, requests, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		User:            c.config.User,
		Auth:            c.auth,
		HostKeyCallback: c.checkHostKey,
	})
	if !stopHandshake() && err == nil {
		sshConn.Close()
		err = errors.New("SSH handshake timed out")
	}
	if err != nil {
		conn.Close()
		stopClose()
		cancel()
		var auth errAuth
		switch {
		case go_errors.As(err, &auth): // from checkHostKey
			return nil, auth
		case strings.Contains(err.Error(), "unable to authenticate"):
			return nil, errAuth{errors.New("wrong username, password or key")}
		}
		return nil, err
	}
	return ssh.NewClient(sshConn, channels, requests), nil
}

// checkHostKey accepts the pinned key, or pins the first key seen when none is configured.
func (c *Client) checkHostKey(_ string, _ net.Addr, key ssh.PublicKey) error {
	got := ssh.FingerprintSHA256(key)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hostKey == "" {
		c.hostKey = got
		errors.LogWarning(c.ctx, "SSH: no hostKey configured, trusting ", got)
	}
	if got != c.hostKey {
		return errAuth{errors.New("the server's host key changed")}
	}
	return nil
}

// watch sends keepalives until the client fails, then forgets it so the next request reconnects.
func (c *Client) watch(client *ssh.Client) {
	done := make(chan struct{})
	go func() {
		client.Wait()
		close(done)
	}()
	defer func() {
		client.Close()
		c.mu.Lock()
		if c.client == client {
			c.client = nil
		}
		c.mu.Unlock()
	}()

	interval := time.Duration(c.config.KeepAliveInterval) * time.Second
	if interval == 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			// SendRequest has no timeout: closing the client unblocks it.
			timeout := time.AfterFunc(keepAliveTimeout, func() { client.Close() })
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			if !timeout.Stop() || err != nil {
				return
			}
		}
	}
}

// Close implements common.Closable.
func (c *Client) Close() error {
	c.cancel()
	c.mu.Lock()
	client := c.client
	c.client = nil
	c.mu.Unlock()
	if client != nil {
		return client.Close()
	}
	return nil
}
