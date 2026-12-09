// Command testsrv provides the server side of the end-to-end tests:
//
//	-web           HTTP on :80 answering the caller's IP, UDP echo on :7
//	-udpgw ADDR    a minimal badvpn-udpgw server
//	-ws ADDR       payload front: eats an HTTP request, answers 101,
//	               then passes raw bytes to -to
//	-tls ADDR      TLS front with a self-signed certificate, to -to
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

func main() {
	web := flag.Bool("web", false, "serve HTTP :80 and UDP echo :7")
	udpgw := flag.String("udpgw", "", "udpgw listen address")
	ws := flag.String("ws", "", "payload front listen address")
	tlsAddr := flag.String("tls", "", "TLS front listen address")
	to := flag.String("to", "127.0.0.1:22", "where fronts forward")
	fwd := flag.String("fwd", "", "plain TCP forward from this address to -to (to reach the UI from the host)")
	flag.Parse()
	if *fwd != "" {
		go front(*fwd, *to, nil, false)
	}
	if *web {
		go udpEcho()
		http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			fmt.Fprintln(w, host)
		})
		go func() { log.Fatal(http.ListenAndServe(":80", nil)) }()
	}
	if *udpgw != "" {
		go serveUDPGW(*udpgw)
	}
	if *ws != "" {
		go front(*ws, *to, nil, true)
	}
	if *tlsAddr != "" {
		go front(*tlsAddr, *to, tlsConfig(), false)
	}
	select {}
}

func udpEcho() {
	pc, err := net.ListenPacket("udp", ":7")
	if err != nil {
		log.Fatal(err)
	}
	buf := make([]byte, 65535)
	for {
		n, a, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pc.WriteTo(append([]byte("echo:"), buf[:n]...), a)
	}
}

func tlsConfig() *tls.Config {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			log.Printf("TLS front: SNI %q", h.ServerName)
			return nil, nil
		},
	}
}

func front(addr, to string, tc *tls.Config, eatHTTP bool) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			var r io.Reader = c
			var w io.Writer = c
			if tc != nil {
				t := tls.Server(c, tc)
				r, w = t, t
			}
			br := bufio.NewReader(r)
			if eatHTTP {
				first := ""
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if first == "" {
						first = strings.TrimSpace(line)
					}
					if line == "\r\n" {
						break
					}
				}
				log.Printf("payload front: %s", first)
				w.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"))
			}
			s, err := net.Dial("tcp", to)
			if err != nil {
				return
			}
			defer s.Close()
			go io.Copy(s, br)
			io.Copy(w, s)
		}(c)
	}
}

func serveUDPGW(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			var wmu sync.Mutex
			conns := map[uint16]*net.UDPConn{}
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
				if len(body) < 3 || body[0]&1 != 0 {
					continue
				}
				flags, id := body[0], binary.LittleEndian.Uint16(body[1:3])
				alen := 4
				if flags&8 != 0 {
					alen = 16
				}
				if len(body) < 3+alen+2 {
					continue
				}
				ip, _ := netip.AddrFromSlice(body[3 : 3+alen])
				dst := netip.AddrPortFrom(ip, binary.BigEndian.Uint16(body[3+alen:]))
				data := body[3+alen+2:]
				uc := conns[id]
				if uc == nil || flags&2 != 0 {
					if uc != nil {
						uc.Close()
					}
					uc, err = net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
					if err != nil {
						continue
					}
					conns[id] = uc
					log.Printf("udpgw: conid %d -> %s", id, dst)
					go func(id uint16, uc *net.UDPConn) {
						buf := make([]byte, 65535)
						for {
							n, err := uc.Read(buf)
							if err != nil {
								return
							}
							src := uc.RemoteAddr().(*net.UDPAddr).AddrPort()
							a := src.Addr().Unmap()
							f := byte(0)
							if a.Is6() {
								f = 8
							}
							pkt := []byte{0, 0, f}
							pkt = binary.LittleEndian.AppendUint16(pkt, id)
							pkt = append(pkt, a.AsSlice()...)
							pkt = binary.BigEndian.AppendUint16(pkt, src.Port())
							pkt = append(pkt, buf[:n]...)
							binary.LittleEndian.PutUint16(pkt, uint16(len(pkt)-2))
							wmu.Lock()
							c.Write(pkt)
							wmu.Unlock()
						}
					}(id, uc)
				}
				uc.Write(data)
			}
		}(c)
	}
}
