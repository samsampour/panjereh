package sshtun

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	socksConnect      = 1
	socksUDPAssociate = 3

	repSucceeded      = 0
	repGeneralFailure = 1
	repHostUnreach    = 4
	repConnRefused    = 5
	repCmdUnsupported = 7
	repAddrUnsupport  = 8
)

func (e *Engine) serve() {
	defer e.wg.Done()
	for {
		c, err := e.ln.Accept()
		if err != nil {
			if e.ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go e.handleSOCKS(c)
	}
}

func (e *Engine) handleSOCKS(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReaderSize(c, 4096)

	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 5 {
		return
	}
	if _, err := br.Discard(int(hdr[1])); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil || req[0] != 5 {
		return
	}
	host, port, err := readAddr(br, req[3])
	if err != nil {
		reply(c, repAddrUnsupport, nil)
		return
	}
	switch req[1] {
	case socksConnect:
		ctx, cancel := context.WithTimeout(e.ctx, 20*time.Second)
		remote, err := e.dial(ctx, net.JoinHostPort(host, strconv.Itoa(port)))
		cancel()
		if err != nil {
			code := byte(repHostUnreach)
			var oce *ssh.OpenChannelError
			if errors.As(err, &oce) {
				code = repConnRefused
			}
			reply(c, code, nil)
			return
		}
		defer remote.Close()
		if err := reply(c, repSucceeded, nil); err != nil {
			return
		}
		_ = c.SetDeadline(time.Time{})
		e.relay(c, br, remote)
	case socksUDPAssociate:
		if e.udpgw == nil {
			reply(c, repCmdUnsupported, nil)
			return
		}
		e.associate(c, br)
	default:
		reply(c, repCmdUnsupported, nil)
	}
}

func (e *Engine) dial(ctx context.Context, addr string) (net.Conn, error) {
	cl, err := e.client(ctx)
	if err != nil {
		return nil, err
	}
	return cl.DialContext(ctx, "tcp", addr)
}

func readAddr(r *bufio.Reader, atyp byte) (string, int, error) {
	var host string
	switch atyp {
	case 1:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom4(b).String()
	case 4:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom16(b).Unmap().String()
	case 3:
		n, err := r.ReadByte()
		if err != nil {
			return "", 0, err
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = string(b)
	default:
		return "", 0, errors.New("bad address type")
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(p[:])), nil
}

// reply writes a SOCKS5 reply; bind nil means 0.0.0.0:0.
func reply(c net.Conn, code byte, bind *net.UDPAddr) error {
	b := []byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}
	if bind != nil {
		if ip4 := bind.IP.To4(); ip4 != nil {
			copy(b[4:8], ip4)
			binary.BigEndian.PutUint16(b[8:], uint16(bind.Port))
		} else {
			b = append([]byte{5, code, 0, 4}, bind.IP.To16()...)
			b = binary.BigEndian.AppendUint16(b, uint16(bind.Port))
		}
	}
	_, err := c.Write(b)
	return err
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

func pipe(dst io.Writer, src io.Reader, ctr *atomic.Int64) {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
			ctr.Add(int64(n))
		}
		if err != nil {
			return
		}
	}
}

type closeWriter interface{ CloseWrite() error }

// relay copies both ways. When one side finishes, the other gets a
// half-close, and both are closed when it finishes too (or after two
// minutes, so stuck halves do not leak).
func (e *Engine) relay(c net.Conn, cr io.Reader, remote net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		pipe(remote, cr, &e.Up)
		if cw, ok := remote.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		pipe(c, remote, &e.Down)
		if cw, ok := c.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	t := time.AfterFunc(2*time.Minute, func() {
		c.Close()
		remote.Close()
	})
	<-done
	t.Stop()
}
