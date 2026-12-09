package sshtun

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/samsampour/panjereh/internal/payload"
	"github.com/samsampour/panjereh/internal/profile"
)

// dialTransport opens the byte stream the SSH protocol runs over:
//
//	TCP to the server (or to the remote proxy, or to the local dnstt port)
//	-> optional TLS with the chosen SNI
//	-> optional payload, with the HTTP replies stripped from the stream.
func (e *Engine) dialTransport(ctx context.Context) (net.Conn, error) {
	s := e.opt.SSH
	first := profile.JoinHostPort(s.Host, s.Port)
	if e.opt.DialAddr != "" {
		first = e.opt.DialAddr
	} else if s.ProxyHost != "" {
		first = profile.JoinHostPort(s.ProxyHost, s.ProxyPort)
	}
	d := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   markControl(e.opt.Mark),
	}
	conn, err := d.DialContext(ctx, "tcp", first)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", first, err)
	}
	if e.opt.DialAddr != "" {
		return conn, nil
	}

	if s.TLS {
		sni := s.SNI
		if sni == "" && net.ParseIP(s.Host) == nil {
			sni = s.Host
		}
		tc := tls.Client(conn, &tls.Config{
			ServerName: sni,
			// SNI tricks need a name that is not the server's, so the
			// certificate cannot be checked; SSH authenticates the server.
			InsecureSkipVerify: true,
		})
		hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := tc.HandshakeContext(hctx)
		cancel()
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("TLS handshake (SNI %q): %w", sni, err)
		}
		conn = tc
	}

	tpl := s.Payload
	if tpl == "" && s.ProxyHost != "" {
		tpl = payload.ConnectPreset
	}
	if tpl != "" {
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		for _, part := range payload.Expand(tpl, s.Host, s.Port) {
			if len(part.Data) > 0 {
				if _, err := conn.Write(part.Data); err != nil {
					conn.Close()
					return nil, fmt.Errorf("send payload: %w", err)
				}
			}
			if part.Pause > 0 {
				select {
				case <-time.After(part.Pause):
				case <-ctx.Done():
					conn.Close()
					return nil, ctx.Err()
				}
			}
		}
		_ = conn.SetWriteDeadline(time.Time{})
		e.logf("payload sent (%d bytes template)", len(tpl))
		conn = &stripConn{Conn: conn, br: bufio.NewReaderSize(conn, 8192), log: e.logf}
	}
	return conn, nil
}

// stripConn removes HTTP responses (and other text lines) that arrive
// before the server's "SSH-" banner. Writes go straight through, so the
// SSH client can send its own banner at once.
type stripConn struct {
	net.Conn
	br     *bufio.Reader
	done   bool
	status string
	log    func(string, ...any)
}

func (c *stripConn) Read(p []byte) (int, error) {
	if !c.done {
		c.done = true
		if err := c.strip(); err != nil {
			return 0, err
		}
	}
	return c.br.Read(p)
}

var errTooMuchText = errors.New("server sent too much text before the SSH banner")

func (c *stripConn) strip() error {
	total := 0
	for i := 0; i < 32; i++ {
		head, err := c.br.Peek(4)
		if err != nil {
			if c.status != "" {
				return fmt.Errorf("closed after reply %q: %w", c.status, err)
			}
			return err
		}
		if string(head) == "SSH-" {
			return nil
		}
		isHTTP := string(head) == "HTTP"
		for {
			line, err := c.br.ReadString('\n')
			total += len(line)
			if err != nil {
				if c.status != "" {
					return fmt.Errorf("closed after reply %q: %w", c.status, err)
				}
				return err
			}
			if total > 64<<10 {
				return errTooMuchText
			}
			line = strings.TrimRight(line, "\r\n")
			if isHTTP && strings.HasPrefix(line, "HTTP/") {
				c.status = line
				if c.log != nil {
					c.log("reply: %s", line)
				}
				continue
			}
			if !isHTTP || line == "" {
				break
			}
		}
	}
	return errTooMuchText
}
