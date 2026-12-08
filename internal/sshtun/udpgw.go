package sshtun

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// badvpn-udpgw protocol, spoken over one SSH channel to the udpgw port:
//
//	packet  = len:uint16le body
//	body    = flags:uint8 conid:uint16le addr data
//	addr    = ipv4:4 port:2 | ipv6:16 port:2   (network byte order)
const (
	udpgwKeepalive = 1 << 0
	udpgwRebind    = 1 << 1
	udpgwIPv6      = 1 << 3

	udpFlowIdle = 2 * time.Minute
)

type udpgwClient struct {
	e    *Engine
	addr string

	mu     sync.Mutex
	conn   net.Conn
	nextID uint16
	byID   map[uint16]*udpFlow
	byKey  map[flowKey]*udpFlow
	wmu    sync.Mutex
}

type flowKey struct {
	sess *udpSession
	dst  netip.AddrPort
}

type udpFlow struct {
	id    uint16
	key   flowKey
	fresh bool
	last  time.Time
}

type udpSession struct {
	pc     *net.UDPConn
	mu     sync.Mutex
	client *net.UDPAddr
}

func newUDPGW(e *Engine, addr string) *udpgwClient {
	return &udpgwClient{e: e, addr: addr, byID: map[uint16]*udpFlow{}, byKey: map[flowKey]*udpFlow{}}
}

func (u *udpgwClient) close() {
	u.mu.Lock()
	if u.conn != nil {
		u.conn.Close()
		u.conn = nil
	}
	u.mu.Unlock()
}

// ensure returns the channel to udpgw, opening it if needed.
func (u *udpgwClient) ensure() (net.Conn, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.conn != nil {
		return u.conn, nil
	}
	ctx, cancel := context.WithTimeout(u.e.ctx, 10*time.Second)
	defer cancel()
	c, err := u.e.dial(ctx, u.addr)
	if err != nil {
		return nil, err
	}
	u.conn = c
	for _, f := range u.byID {
		f.fresh = true // the new udpgw session does not know old ids
	}
	go u.readLoop(c)
	return c, nil
}

func (u *udpgwClient) drop(c net.Conn) {
	u.mu.Lock()
	if u.conn == c {
		u.conn = nil
	}
	u.mu.Unlock()
	c.Close()
}

func (u *udpgwClient) flow(sess *udpSession, dst netip.AddrPort) (*udpFlow, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	k := flowKey{sess, dst}
	now := time.Now()
	if f, ok := u.byKey[k]; ok {
		f.last = now
		fresh := f.fresh
		f.fresh = false
		return f, fresh
	}
	if len(u.byID) >= 4096 {
		u.gcLocked(now)
	}
	for {
		u.nextID++
		if old, used := u.byID[u.nextID]; used {
			if now.Sub(old.last) < udpFlowIdle {
				continue
			}
			delete(u.byKey, old.key)
		}
		break
	}
	f := &udpFlow{id: u.nextID, key: k, last: now}
	u.byID[f.id] = f
	u.byKey[k] = f
	return f, true
}

func (u *udpgwClient) gcLocked(now time.Time) {
	for id, f := range u.byID {
		if now.Sub(f.last) > udpFlowIdle {
			delete(u.byID, id)
			delete(u.byKey, f.key)
		}
	}
}

func (u *udpgwClient) forget(sess *udpSession) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for id, f := range u.byID {
		if f.key.sess == sess {
			delete(u.byID, id)
			delete(u.byKey, f.key)
		}
	}
}

func (u *udpgwClient) send(sess *udpSession, dst netip.AddrPort, data []byte) error {
	c, err := u.ensure()
	if err != nil {
		return err
	}
	f, fresh := u.flow(sess, dst)
	var flags byte
	if fresh {
		flags |= udpgwRebind
	}
	pkt := encodeUDPGW(flags, f.id, dst, data)
	u.wmu.Lock()
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err = c.Write(pkt)
	u.wmu.Unlock()
	if err != nil {
		u.drop(c)
	}
	return err
}

func encodeUDPGW(flags byte, id uint16, dst netip.AddrPort, data []byte) []byte {
	ip := dst.Addr().Unmap()
	alen := 4
	if ip.Is6() {
		flags |= udpgwIPv6
		alen = 16
	}
	body := 3 + alen + 2 + len(data)
	pkt := make([]byte, 2, 2+body)
	binary.LittleEndian.PutUint16(pkt, uint16(body))
	pkt = append(pkt, flags)
	pkt = binary.LittleEndian.AppendUint16(pkt, id)
	pkt = append(pkt, ip.AsSlice()...)
	pkt = binary.BigEndian.AppendUint16(pkt, dst.Port())
	return append(pkt, data...)
}

func decodeUDPGW(body []byte) (flags byte, id uint16, src netip.AddrPort, data []byte, err error) {
	if len(body) < 3 {
		return 0, 0, src, nil, errors.New("short udpgw packet")
	}
	flags = body[0]
	id = binary.LittleEndian.Uint16(body[1:3])
	rest := body[3:]
	alen := 4
	if flags&udpgwIPv6 != 0 {
		alen = 16
	}
	if flags&udpgwKeepalive != 0 && len(rest) < alen+2 {
		return flags, id, src, nil, nil
	}
	if len(rest) < alen+2 {
		return 0, 0, src, nil, errors.New("short udpgw address")
	}
	addr, _ := netip.AddrFromSlice(rest[:alen])
	src = netip.AddrPortFrom(addr, binary.BigEndian.Uint16(rest[alen:alen+2]))
	return flags, id, src, rest[alen+2:], nil
}

func (u *udpgwClient) readLoop(c net.Conn) {
	defer u.drop(c)
	br := bufio.NewReaderSize(c, 64<<10)
	var lenb [2]byte
	buf := make([]byte, 65535)
	for {
		if _, err := io.ReadFull(br, lenb[:]); err != nil {
			return
		}
		n := int(binary.LittleEndian.Uint16(lenb[:]))
		body := buf[:n]
		if _, err := io.ReadFull(br, body); err != nil {
			return
		}
		flags, id, src, data, err := decodeUDPGW(body)
		if err != nil || flags&udpgwKeepalive != 0 {
			continue
		}
		u.mu.Lock()
		f := u.byID[id]
		u.mu.Unlock()
		if f == nil {
			continue
		}
		sess := f.key.sess
		sess.mu.Lock()
		to := sess.client
		sess.mu.Unlock()
		if to == nil {
			continue
		}
		pkt := appendSocksUDPHeader(make([]byte, 0, len(data)+22), src)
		pkt = append(pkt, data...)
		_, _ = sess.pc.WriteToUDP(pkt, to)
		u.e.Down.Add(int64(len(data)))
	}
}

func appendSocksUDPHeader(b []byte, a netip.AddrPort) []byte {
	ip := a.Addr().Unmap()
	if ip.Is4() {
		b = append(b, 0, 0, 0, 1)
	} else {
		b = append(b, 0, 0, 0, 4)
	}
	b = append(b, ip.AsSlice()...)
	return binary.BigEndian.AppendUint16(b, a.Port())
}

// associate serves one SOCKS5 UDP ASSOCIATE until its TCP control
// connection closes.
func (e *Engine) associate(c net.Conn, br *bufio.Reader) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		reply(c, repGeneralFailure, nil)
		return
	}
	defer pc.Close()
	if err := reply(c, repSucceeded, pc.LocalAddr().(*net.UDPAddr)); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	sess := &udpSession{pc: pc}
	defer e.udpgw.forget(sess)
	go func() {
		_, _ = io.Copy(io.Discard, br)
		pc.Close()
	}()
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		sess.mu.Lock()
		sess.client = from
		sess.mu.Unlock()
		dst, data, ok := parseSocksUDP(buf[:n])
		if !ok {
			continue
		}
		if err := e.udpgw.send(sess, dst, data); err == nil {
			e.Up.Add(int64(len(data)))
		}
	}
}

// parseSocksUDP reads the SOCKS5 UDP request header. Domain names are
// not supported (sing-box sends IPs for TUN traffic).
func parseSocksUDP(b []byte) (netip.AddrPort, []byte, bool) {
	if len(b) < 4 || b[2] != 0 {
		return netip.AddrPort{}, nil, false
	}
	var ip netip.Addr
	off := 4
	switch b[3] {
	case 1:
		if len(b) < off+6 {
			return netip.AddrPort{}, nil, false
		}
		ip = netip.AddrFrom4([4]byte(b[off : off+4]))
		off += 4
	case 4:
		if len(b) < off+18 {
			return netip.AddrPort{}, nil, false
		}
		ip = netip.AddrFrom16([16]byte(b[off : off+16])).Unmap()
		off += 16
	default:
		return netip.AddrPort{}, nil, false
	}
	port := binary.BigEndian.Uint16(b[off:])
	return netip.AddrPortFrom(ip, port), b[off+2:], true
}
