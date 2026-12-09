package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/samsampour/panjereh/internal/api"
	"github.com/samsampour/panjereh/internal/core"
	"github.com/samsampour/panjereh/internal/netfw"
	"github.com/samsampour/panjereh/internal/profile"
	"github.com/samsampour/panjereh/internal/sshtun"
)

// session is one connection attempt that lasts until Disconnect. It
// restarts the cores itself if they die.
type session struct {
	d      *Daemon
	p      *profile.Profile
	set    profile.Settings
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	first  chan error

	ssh    *sshtun.Engine
	procs  []*core.Process
	box    *core.Process
	clash  string
	secret string
	files  []string
}

// Connect connects to profile id, replacing any current connection. It
// returns when the first attempt has worked or failed.
func (d *Daemon) Connect(id string) error {
	d.connMu.Lock()
	defer d.connMu.Unlock()

	var p *profile.Profile
	var set profile.Settings
	d.store.View(func(st *State) { p, set = st.profile(id), st.Settings })
	if p == nil {
		return errNoProfile
	}
	tun := set.Mode == profile.ModeTUN
	if tun && !d.root {
		return errors.New("TUN mode needs root: run the panjereh service (sudo systemctl start panjereh) or switch to proxy mode")
	}
	d.stopSession()

	d.setState(api.StateConnecting, p, nil)
	d.logf("daemon", "connecting to %q (%s, %s mode)", p.Name, p.Kind, set.Mode)
	if d.root {
		if tun {
			if err := netfw.AddMarkRule(netfw.Mark); err != nil {
				d.logf("daemon", "warning: routing rule: %v", err)
			}
		} else {
			netfw.DelMarkRule()
		}
		if tun && set.KillSwitch {
			if err := netfw.EnableKillSwitch(netfw.KillSwitch{Tun: set.TunName, Mark: netfw.Mark, AllowLAN: set.AllowLAN}); err != nil {
				d.cleanupFirewall()
				d.setState(api.StateDisconnected, nil, err)
				return fmt.Errorf("kill switch: %w", err)
			}
		} else {
			_ = netfw.DisableKillSwitch()
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &session{d: d, p: p, set: set, ctx: ctx, cancel: cancel, done: make(chan struct{}), first: make(chan error, 1)}
	d.mu.Lock()
	d.sess = s
	d.up, d.down = 0, 0
	d.mu.Unlock()
	go s.run()

	if err := <-s.first; err != nil {
		cancel()
		<-s.done
		d.mu.Lock()
		d.sess = nil
		d.mu.Unlock()
		d.cleanupFirewall()
		d.setState(api.StateDisconnected, nil, err)
		d.logf("daemon", "connect failed: %v", err)
		return err
	}
	_ = d.store.Update(func(st *State) error {
		st.Settings.LastProfile = id
		return nil
	})
	return nil
}

// Disconnect stops the connection and removes the firewall rules.
func (d *Daemon) Disconnect() error {
	d.connMu.Lock()
	defer d.connMu.Unlock()
	d.stopSession()
	d.cleanupFirewall()
	d.setState(api.StateDisconnected, nil, nil)
	return nil
}

func (d *Daemon) stopSession() {
	d.mu.Lock()
	s := d.sess
	d.sess = nil
	d.mu.Unlock()
	if s != nil {
		s.cancel()
		<-s.done
		d.logf("daemon", "disconnected from %q", s.p.Name)
	}
}

func (d *Daemon) cleanupFirewall() {
	if d.root {
		_ = netfw.DisableKillSwitch()
		netfw.DelMarkRule()
	}
}

func (d *Daemon) current(s *session) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sess == s
}

func (s *session) run() {
	defer close(s.done)
	backoff := 2 * time.Second
	started := false
	for {
		err := s.start()
		if !started {
			s.first <- err
			if err != nil {
				s.stop()
				return
			}
			started = true
		}
		if err == nil {
			s.d.setState(api.StateConnected, s.p, nil)
			s.d.logf("daemon", "connected to %q", s.p.Name)
			backoff = 2 * time.Second
			err = s.wait()
		}
		s.stop()
		if s.ctx.Err() != nil {
			return
		}
		s.d.logf("daemon", "connection broke: %v; retrying in %s", err, backoff)
		s.d.setState(api.StateReconnecting, s.p, err)
		select {
		case <-time.After(backoff):
		case <-s.ctx.Done():
			return
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

func (s *session) writeConfig(name string, b []byte) (string, error) {
	path := filepath.Join(s.d.opt.RunDir, name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return "", err
	}
	s.files = append(s.files, path)
	return path, nil
}

func (s *session) start() error {
	tun := s.set.Mode == profile.ModeTUN
	mark := 0
	if tun {
		mark = netfw.Mark
	}
	if err := portFree(s.set.ProxyPort); err != nil {
		return err
	}
	var up core.Upstream
	var helpers []string

	switch {
	case s.p.SSH != nil:
		opt := *s.p.SSH
		dial := ""
		if opt.DNSTT != nil {
			addr, bin, err := s.startDNSTT(opt.DNSTT)
			if err != nil {
				return err
			}
			dial = addr
			helpers = append(helpers, bin)
		}
		id := s.p.ID
		eng := sshtun.New(sshtun.Options{
			SSH: opt, Mark: mark, DialAddr: dial, Log: s.d.logger("ssh"),
			OnHostKey: func(fp string) { s.d.saveHostKey(id, fp) },
			OnState:   func(live int, err error) { s.sshState(live, err) },
		})
		ctx, cancel := context.WithTimeout(s.ctx, 45*time.Second)
		err := eng.Start(ctx)
		cancel()
		if err != nil {
			return err
		}
		s.ssh = eng
		up = core.Upstream{SocksPort: eng.Addr().Port, SocksUDP: eng.UDP()}
		if !eng.UDP() {
			s.d.logf("ssh", "no UDPGW port set: UDP apps fall back to TCP, DNS goes over TCP")
		}
	case core.NeedsXray(s.p):
		bin, err := core.FindBinary("xray")
		if err != nil {
			return fmt.Errorf("this profile needs Xray (%s transport): %w", s.p.Proxy.Network, err)
		}
		port, err := core.FreePort()
		if err != nil {
			return err
		}
		cfg, err := core.BuildXray(s.p, port, mark)
		if err != nil {
			return err
		}
		path, err := s.writeConfig("xray.json", cfg)
		if err != nil {
			return err
		}
		proc, err := core.Start("xray", bin, []string{"run", "-c", path}, func(l string) { s.d.logf("xray", "%s", l) })
		if err != nil {
			return err
		}
		s.procs = append(s.procs, proc)
		ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
		err = core.WaitPort(ctx, proc, "127.0.0.1:"+strconv.Itoa(port))
		cancel()
		if err != nil {
			return err
		}
		up = core.Upstream{SocksPort: port, SocksUDP: true}
	}

	bin, err := core.FindBinary("sing-box")
	if err != nil {
		return err
	}
	clashPort, err := core.FreePort()
	if err != nil {
		return err
	}
	s.clash = "127.0.0.1:" + strconv.Itoa(clashPort)
	s.secret = randomHex(16)
	opts := core.Options{Settings: s.set, Mark: mark, HelperPaths: helpers, ClashAPI: s.clash, Secret: s.secret}
	if tun {
		opts.DirectDNS = netfw.DirectDNS()
		if opts.DirectDNS == "" {
			opts.DirectDNS = "1.1.1.1"
		}
	}
	cfg, err := core.BuildSingBox(s.p, up, opts)
	if err != nil {
		return err
	}
	path, err := s.writeConfig("core.json", cfg)
	if err != nil {
		return err
	}
	if err := core.Check(bin, path); err != nil {
		return fmt.Errorf("sing-box refused the config: %w", err)
	}
	box, err := core.Start("sing-box", bin, []string{"run", "-c", path}, func(l string) { s.d.logf("core", "%s", l) })
	if err != nil {
		return err
	}
	s.box = box
	ctx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
	err = core.WaitPort(ctx, box, "127.0.0.1:"+strconv.Itoa(s.set.ProxyPort))
	cancel()
	if err != nil {
		lines, _ := s.d.logs.Last(3)
		return fmt.Errorf("%w (%s)", err, strings.Join(lines, " | "))
	}
	return nil
}

func (s *session) startDNSTT(c *profile.DNSTT) (string, string, error) {
	bin, err := core.FindBinary("dnstt-client")
	if err != nil {
		return "", "", err
	}
	port, err := core.FreePort()
	if err != nil {
		return "", "", err
	}
	kind, target, ok := strings.Cut(c.Resolver, ":")
	if !ok || (kind != "udp" && kind != "dot" && kind != "doh") {
		return "", "", fmt.Errorf("DNSTT resolver must look like udp:8.8.8.8:53, dot:dns.google:853 or doh:https://dns.google/dns-query")
	}
	addr := "127.0.0.1:" + strconv.Itoa(port)
	args := []string{"-" + kind, target, "-pubkey", c.PubKey, c.Domain, addr}
	proc, err := core.Start("dnstt", bin, args, func(l string) { s.d.logf("dnstt", "%s", l) })
	if err != nil {
		return "", "", err
	}
	s.procs = append(s.procs, proc)
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	if err := core.WaitPort(ctx, proc, addr); err != nil {
		return "", "", err
	}
	return addr, bin, nil
}

// wait returns when a core exits or the session ends.
func (s *session) wait() error {
	cases := []*core.Process{s.box}
	cases = append(cases, s.procs...)
	exited := make(chan *core.Process, len(cases))
	for _, p := range cases {
		go func(p *core.Process) {
			select {
			case <-p.Done():
				exited <- p
			case <-s.ctx.Done():
			}
		}(p)
	}
	select {
	case p := <-exited:
		return fmt.Errorf("%s exited: %v", p.Name, p.Err())
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

func (s *session) stop() {
	if s.box != nil {
		s.box.Stop(5 * time.Second)
		s.box = nil
	}
	if s.ssh != nil {
		s.ssh.Close()
		s.ssh = nil
	}
	for _, p := range s.procs {
		p.Stop(3 * time.Second)
	}
	s.procs = nil
	for _, f := range s.files {
		os.Remove(f)
	}
	s.files = nil
}

func (s *session) sshState(live int, err error) {
	if !s.d.current(s) || s.ctx.Err() != nil {
		return
	}
	s.d.mu.Lock()
	state := s.d.state
	s.d.mu.Unlock()
	switch {
	case live == 0 && state == api.StateConnected:
		s.d.setState(api.StateReconnecting, s.p, err)
	case live > 0 && state == api.StateReconnecting && s.box != nil:
		s.d.setState(api.StateConnected, s.p, nil)
	}
}

func (d *Daemon) saveHostKey(id, fp string) {
	_ = d.store.Update(func(st *State) error {
		if p := st.profile(id); p != nil && p.SSH != nil && p.SSH.HostKey == "" {
			p.SSH.HostKey = fp
		}
		return nil
	})
}

func portFree(port int) error {
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return fmt.Errorf("local proxy port %d is busy (another VPN app?); change it in settings", port)
	}
	ln.Close()
	return nil
}
