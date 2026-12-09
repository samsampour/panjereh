package sshtun

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/samsampour/panjereh/internal/payload"
	"github.com/samsampour/panjereh/internal/profile"
)

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func portOf(a net.Addr) int { return a.(*net.TCPAddr).Port }

func pipeBoth(a, b net.Conn) {
	go func() { io.Copy(a, b); a.Close() }()
	io.Copy(b, a)
	b.Close()
}

// startSSHServer runs an SSH server accepting u/p with direct-tcpip.
func startSSHServer(t *testing.T) (net.Listener, string) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if c.User() == "u" && string(pw) == "p" {
			return nil, nil
		}
		return nil, io.EOF
	}}
	cfg.AddHostKey(signer)
	ln := listen(t)
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					if nch.ChannelType() != "direct-tcpip" {
						nch.Reject(ssh.UnknownChannelType, "no")
						continue
					}
					var req struct {
						Host     string
						Port     uint32
						OrigHost string
						OrigPort uint32
					}
					ssh.Unmarshal(nch.ExtraData(), &req)
					target, err := net.Dial("tcp", net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port))))
					if err != nil {
						nch.Reject(ssh.ConnectionFailed, err.Error())
						continue
					}
					ch, creqs, _ := nch.Accept()
					go ssh.DiscardRequests(creqs)
					go func() {
						go func() { io.Copy(ch, target); ch.CloseWrite() }()
						io.Copy(target, ch)
						target.Close()
						ch.Close()
					}()
				}
			}()
		}
	}()
	return ln, ssh.FingerprintSHA256(signer.PublicKey())
}

func startEcho(t *testing.T) net.Listener {
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln
}

// startPayloadFront eats the HTTP payload (in several writes), answers
// 101 and then passes raw bytes to the SSH server.
func startPayloadFront(t *testing.T, sshAddr string, got chan<- string) net.Listener {
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				br := bufio.NewReader(c)
				var req strings.Builder
				for strings.Count(req.String(), "\r\n\r\n") < 2 {
					line, err := br.ReadString('\n')
					if err != nil {
						c.Close()
						return
					}
					req.WriteString(line)
				}
				got <- req.String()
				c.Write([]byte("HTTP/1.1 200 OK\r\nServer: x\r\n\r\nHTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"))
				s, _ := net.Dial("tcp", sshAddr)
				go func() { io.Copy(s, br); s.Close() }()
				io.Copy(c, s)
				c.Close()
			}()
		}
	}()
	return ln
}

func selfSigned(t *testing.T) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startTLSFront(t *testing.T, sshAddr string, sni chan<- string) net.Listener {
	ln := listen(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{selfSigned(t)},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) { sni <- h.ServerName; return nil, nil }}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				tc := tls.Server(c, cfg)
				s, err := net.Dial("tcp", sshAddr)
				if err != nil {
					return
				}
				pipeBoth(tc, s)
			}()
		}
	}()
	return ln
}

func startConnectProxy(t *testing.T) net.Listener {
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				br := bufio.NewReader(c)
				first, _ := br.ReadString('\n')
				for {
					l, err := br.ReadString('\n')
					if err != nil || l == "\r\n" {
						break
					}
				}
				f := strings.Fields(first)
				if len(f) < 2 || f[0] != "CONNECT" {
					c.Close()
					return
				}
				s, err := net.Dial("tcp", f[1])
				if err != nil {
					c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					c.Close()
					return
				}
				c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				go func() { io.Copy(s, br); s.Close() }()
				io.Copy(c, s)
				c.Close()
			}()
		}
	}()
	return ln
}

// startUDPGW is a minimal udpgw server: it relays each conid through
// its own UDP socket.
func startUDPGW(t *testing.T) net.Listener {
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var wmu sync.Mutex
				socks := map[uint16]*net.UDPConn{}
				br := bufio.NewReader(c)
				for {
					var lb [2]byte
					if _, err := io.ReadFull(br, lb[:]); err != nil {
						return
					}
					body := make([]byte, binary.LittleEndian.Uint16(lb[:]))
					if _, err := io.ReadFull(br, body); err != nil {
						return
					}
					flags, id, dst, data, err := decodeUDPGW(body)
					if err != nil || flags&udpgwKeepalive != 0 {
						continue
					}
					uc := socks[id]
					if uc == nil {
						uc, _ = net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
						socks[id] = uc
						go func(id uint16, uc *net.UDPConn) {
							buf := make([]byte, 65535)
							for {
								n, err := uc.Read(buf)
								if err != nil {
									return
								}
								src := uc.RemoteAddr().(*net.UDPAddr).AddrPort()
								wmu.Lock()
								c.Write(encodeUDPGW(0, id, src, buf[:n]))
								wmu.Unlock()
							}
						}(id, uc)
					}
					uc.Write(data)
				}
			}()
		}
	}()
	return ln
}

func socksDial(t *testing.T, proxy, target string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	host, port, _ := net.SplitHostPort(target)
	p, _ := strconv.Atoi(port)
	req := []byte{5, 1, 0, 5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(p))
	c.Write(req)
	resp := make([]byte, 12)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatalf("socks reply: %v", err)
	}
	if resp[3] != 0 {
		t.Fatalf("socks refused: %v", resp)
	}
	return c
}

func checkEcho(t *testing.T, e *Engine, echoAddr string) {
	t.Helper()
	c := socksDial(t, e.Addr().String(), strings.Replace(echoAddr, "127.0.0.1", "localhost", 1))
	defer c.Close()
	msg := []byte("hello through ssh")
	c.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != string(msg) {
		t.Fatalf("echo: %q %v", got, err)
	}
}

func run(t *testing.T, s profile.SSH, dial string) *Engine {
	t.Helper()
	e := New(Options{SSH: s, DialAddr: dial, Log: t.Logf})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := e.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { e.Close() })
	return e
}

func TestDirectAndHostKey(t *testing.T) {
	srv, fp := startSSHServer(t)
	echo := startEcho(t)
	var trusted string
	s := profile.SSH{Host: "127.0.0.1", Port: portOf(srv.Addr()), User: "u", Password: "p", Connections: 2}
	e := New(Options{SSH: s, OnHostKey: func(f string) { trusted = f }})
	if err := e.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	checkEcho(t, e, echo.Addr().String())
	if trusted != fp {
		t.Fatalf("trusted %q want %q", trusted, fp)
	}

	s.HostKey = "SHA256:wrong"
	bad := New(Options{SSH: s})
	err := bad.Start(context.Background())
	if _, ok := err.(*HostKeyError); !ok {
		t.Fatalf("want host key error, got %v", err)
	}

	s.HostKey, s.Password = "", "nope"
	if err := New(Options{SSH: s}).Start(context.Background()); err == nil || !strings.Contains(err.Error(), "login failed") {
		t.Fatalf("want login failed, got %v", err)
	}
}

func TestPayloadSplit(t *testing.T) {
	srv, _ := startSSHServer(t)
	echo := startEcho(t)
	got := make(chan string, 1)
	front := startPayloadFront(t, srv.Addr().String(), got)
	s := profile.SSH{Host: "127.0.0.1", Port: portOf(front.Addr()), User: "u", Password: "p",
		Payload: "GET / HTTP/1.1[crlf]Host: bug.example[crlf][crlf][split]" + payload.WebSocketPreset}
	e := run(t, s, "")
	req := <-got
	if !strings.Contains(req, "Host: bug.example") || !strings.Contains(req, "Upgrade: websocket") {
		t.Fatalf("payload seen by server: %q", req)
	}
	checkEcho(t, e, echo.Addr().String())
}

func TestTLSWithSNI(t *testing.T) {
	srv, _ := startSSHServer(t)
	echo := startEcho(t)
	sni := make(chan string, 4)
	front := startTLSFront(t, srv.Addr().String(), sni)
	s := profile.SSH{Host: "127.0.0.1", Port: portOf(front.Addr()), User: "u", Password: "p", TLS: true, SNI: "zula.ir"}
	e := run(t, s, "")
	if got := <-sni; got != "zula.ir" {
		t.Fatalf("sni %q", got)
	}
	checkEcho(t, e, echo.Addr().String())
}

func TestRemoteProxy(t *testing.T) {
	srv, _ := startSSHServer(t)
	echo := startEcho(t)
	px := startConnectProxy(t)
	s := profile.SSH{Host: "127.0.0.1", Port: portOf(srv.Addr()), User: "u", Password: "p",
		ProxyHost: "127.0.0.1", ProxyPort: portOf(px.Addr())}
	e := run(t, s, "")
	checkEcho(t, e, echo.Addr().String())
}

func TestUDPGW(t *testing.T) {
	srv, _ := startSSHServer(t)
	gw := startUDPGW(t)
	uecho, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer uecho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := uecho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			uecho.WriteToUDP(append([]byte("re:"), buf[:n]...), a)
		}
	}()
	s := profile.SSH{Host: "127.0.0.1", Port: portOf(srv.Addr()), User: "u", Password: "p", UDPGW: portOf(gw.Addr())}
	e := run(t, s, "")

	ctl, _ := net.Dial("tcp", e.Addr().String())
	defer ctl.Close()
	ctl.SetDeadline(time.Now().Add(10 * time.Second))
	ctl.Write([]byte{5, 1, 0})
	io.ReadFull(ctl, make([]byte, 2))
	ctl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(ctl, rep); err != nil || rep[1] != 0 {
		t.Fatalf("associate: %v %v", rep, err)
	}
	relay := &net.UDPAddr{IP: net.IP(rep[4:8]), Port: int(binary.BigEndian.Uint16(rep[8:]))}
	uc, _ := net.DialUDP("udp", nil, relay)
	defer uc.Close()
	dst := uecho.LocalAddr().(*net.UDPAddr).AddrPort()
	pkt := appendSocksUDPHeader(nil, dst)
	uc.Write(append(pkt, "ping"...))
	uc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2048)
	n, err := uc.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	src, data, ok := parseSocksUDP(buf[:n])
	if !ok || string(data) != "re:ping" || src != netip.AddrPortFrom(dst.Addr(), dst.Port()) {
		t.Fatalf("udp reply %v %q %v", src, data, ok)
	}
}
