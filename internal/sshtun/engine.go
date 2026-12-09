// Package sshtun is the SSH tunnel engine: it keeps one or more SSH
// connections to the server (through payload / TLS / proxy transports),
// and serves a local SOCKS5 proxy whose connections are opened as SSH
// direct-tcpip channels. UDP is carried through badvpn-udpgw when the
// server has it.
package sshtun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/samsampour/panjereh/internal/profile"
)

// Options configure an Engine.
type Options struct {
	SSH profile.SSH
	// Listen is the local SOCKS5 address, "127.0.0.1:0" picks a free port.
	Listen string
	// Mark is set as SO_MARK on sockets to the server so they bypass the
	// TUN routes and the kill switch (Linux only, 0 = none).
	Mark int
	// DialAddr replaces the first hop (used for the local dnstt port).
	DialAddr string
	Log      func(format string, args ...any)
	// OnHostKey is called with the server key fingerprint when it was
	// trusted for the first time.
	OnHostKey func(fingerprint string)
	// OnState is called when the number of live SSH connections changes.
	OnState func(live int, lastErr error)
}

// Engine is a running SSH tunnel.
type Engine struct {
	opt    Options
	ctx    context.Context
	cancel context.CancelFunc
	ln     net.Listener
	wg     sync.WaitGroup

	mu      sync.Mutex
	clients []*ssh.Client
	changed chan struct{}
	lastErr error
	pinned  string

	rr       atomic.Uint32
	Up, Down atomic.Int64

	udpgw *udpgwClient
}

// HostKeyError means the server key changed since it was trusted.
type HostKeyError struct{ Want, Got string }

func (e *HostKeyError) Error() string {
	return fmt.Sprintf("server key changed (trusted %s, got %s); if this is expected, clear the saved key of this profile", e.Want, e.Got)
}

// New prepares an engine; Start connects it.
func New(opt Options) *Engine {
	if opt.Listen == "" {
		opt.Listen = "127.0.0.1:0"
	}
	n := opt.SSH.Connections
	if n < 1 {
		n = 1
	}
	if n > 8 {
		n = 8
	}
	e := &Engine{opt: opt, clients: make([]*ssh.Client, n), changed: make(chan struct{}), pinned: opt.SSH.HostKey}
	if opt.SSH.UDPGW > 0 {
		e.udpgw = newUDPGW(e, fmt.Sprintf("127.0.0.1:%d", opt.SSH.UDPGW))
	}
	return e
}

func (e *Engine) logf(format string, args ...any) {
	if e.opt.Log != nil {
		e.opt.Log(format, args...)
	}
}

// Start makes the first SSH connection (so a wrong password or a dead
// server is reported at once), then serves SOCKS5 and keeps the
// connections alive in the background until Close.
func (e *Engine) Start(ctx context.Context) error {
	e.ctx, e.cancel = context.WithCancel(context.Background())
	first, err := e.connect(ctx)
	if err != nil {
		e.cancel()
		return err
	}
	ln, err := net.Listen("tcp", e.opt.Listen)
	if err != nil {
		first.Close()
		e.cancel()
		return fmt.Errorf("listen %s: %w", e.opt.Listen, err)
	}
	e.ln = ln
	for i := range e.clients {
		var c *ssh.Client
		if i == 0 {
			c = first
		}
		e.wg.Add(1)
		go e.maintain(i, c)
	}
	e.wg.Add(1)
	go e.serve()
	return nil
}

// Addr is the local SOCKS5 address.
func (e *Engine) Addr() *net.TCPAddr { return e.ln.Addr().(*net.TCPAddr) }

// UDP reports whether UDP is carried (through udpgw).
func (e *Engine) UDP() bool { return e.udpgw != nil }

// Close stops everything.
func (e *Engine) Close() error {
	if e.cancel == nil {
		return nil
	}
	e.cancel()
	if e.ln != nil {
		e.ln.Close()
	}
	e.mu.Lock()
	for _, c := range e.clients {
		if c != nil {
			c.Close()
		}
	}
	e.mu.Unlock()
	if e.udpgw != nil {
		e.udpgw.close()
	}
	e.wg.Wait()
	return nil
}

// Live is the number of SSH connections that are up.
func (e *Engine) Live() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, c := range e.clients {
		if c != nil {
			n++
		}
	}
	return n
}

func (e *Engine) connect(ctx context.Context) (*ssh.Client, error) {
	s := e.opt.SSH
	conn, err := e.dialTransport(ctx)
	if err != nil {
		return nil, err
	}
	var auth []ssh.AuthMethod
	if s.PrivateKey != "" {
		signer, err := ssh.ParsePrivateKey([]byte(s.PrivateKey))
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("private key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if s.Password != "" {
		pw := s.Password
		auth = append(auth, ssh.Password(pw), ssh.KeyboardInteractive(
			func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = pw
				}
				return answers, nil
			}))
	}
	cfg := &ssh.ClientConfig{
		User:            s.User,
		Auth:            auth,
		HostKeyCallback: e.checkHostKey,
		ClientVersion:   "SSH-2.0-OpenSSH_9.6p1",
		Timeout:         20 * time.Second,
	}
	_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
	addr := profile.JoinHostPort(s.Host, s.Port)
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return nil, friendlySSHError(err)
	}
	_ = conn.SetDeadline(time.Time{})
	e.logf("SSH connected to %s as %s (server %s)", addr, s.User, sc.ServerVersion())
	return ssh.NewClient(sc, chans, reqs), nil
}

func friendlySSHError(err error) error {
	msg := err.Error()
	var hk *HostKeyError
	switch {
	case errors.As(err, &hk):
		return hk
	case strings.Contains(msg, "unable to authenticate"):
		return fmt.Errorf("login failed: wrong user name or password (%v)", err)
	case strings.Contains(msg, "handshake failed: EOF"), strings.Contains(msg, "connection reset"):
		return fmt.Errorf("the server closed the connection during the SSH handshake; check the port, payload, SNI and mode (%v)", err)
	}
	return err
}

func (e *Engine) checkHostKey(_ string, _ net.Addr, key ssh.PublicKey) error {
	fp := ssh.FingerprintSHA256(key)
	if e.opt.SSH.SkipHostKey {
		return nil
	}
	e.mu.Lock()
	pinned := e.pinned
	if pinned == "" {
		e.pinned = fp
	}
	e.mu.Unlock()
	if pinned == "" {
		e.logf("trusting server key %s", fp)
		if e.opt.OnHostKey != nil {
			e.opt.OnHostKey(fp)
		}
		return nil
	}
	if pinned != fp {
		return &HostKeyError{Want: pinned, Got: fp}
	}
	return nil
}

// maintain keeps slot i connected until the engine closes.
func (e *Engine) maintain(i int, c *ssh.Client) {
	defer e.wg.Done()
	backoff := time.Second
	for e.ctx.Err() == nil {
		if c == nil {
			var err error
			c, err = e.connect(e.ctx)
			if err != nil {
				if e.ctx.Err() != nil {
					return
				}
				e.setErr(err)
				e.logf("SSH connection %d failed: %v (retry in %s)", i+1, err, backoff)
				select {
				case <-time.After(backoff):
				case <-e.ctx.Done():
					return
				}
				if backoff < 30*time.Second {
					backoff *= 2
				}
				continue
			}
			backoff = time.Second
		}
		e.setClient(i, c)
		err := e.keepalive(c)
		e.setClient(i, nil)
		c.Close()
		c = nil
		if e.ctx.Err() != nil {
			return
		}
		e.setErr(err)
		e.logf("SSH connection %d lost: %v; reconnecting", i+1, err)
	}
}

// keepalive returns when the connection dies.
func (e *Engine) keepalive(c *ssh.Client) error {
	dead := make(chan error, 1)
	go func() { dead <- c.Wait() }()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return e.ctx.Err()
		case err := <-dead:
			if err == nil {
				err = errors.New("connection closed")
			}
			return err
		case <-t.C:
			res := make(chan error, 1)
			go func() {
				_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
				res <- err
			}()
			select {
			case err := <-res:
				if err != nil {
					return fmt.Errorf("keepalive: %w", err)
				}
			case <-time.After(20 * time.Second):
				return errors.New("keepalive timed out")
			case <-e.ctx.Done():
				return e.ctx.Err()
			}
		}
	}
}

func (e *Engine) setClient(i int, c *ssh.Client) {
	e.mu.Lock()
	e.clients[i] = c
	close(e.changed)
	e.changed = make(chan struct{})
	live := 0
	for _, x := range e.clients {
		if x != nil {
			live++
		}
	}
	err := e.lastErr
	e.mu.Unlock()
	if e.opt.OnState != nil {
		e.opt.OnState(live, err)
	}
}

func (e *Engine) setErr(err error) {
	e.mu.Lock()
	e.lastErr = err
	e.mu.Unlock()
}

// client waits for a live SSH connection, picking them in turn.
func (e *Engine) client(ctx context.Context) (*ssh.Client, error) {
	for {
		e.mu.Lock()
		var live []*ssh.Client
		for _, c := range e.clients {
			if c != nil {
				live = append(live, c)
			}
		}
		ch := e.changed
		e.mu.Unlock()
		if len(live) > 0 {
			return live[int(e.rr.Add(1))%len(live)], nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, errors.New("no SSH connection")
		}
	}
}
