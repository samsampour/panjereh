// Package daemon is the background service: it keeps the profiles and
// settings, runs the connection (SSH engine / Xray helper / sing-box,
// firewall rules) and serves the API on a Unix socket and the web UI on
// localhost.
package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/samsampour/panjereh/internal/api"
	"github.com/samsampour/panjereh/internal/core"
	"github.com/samsampour/panjereh/internal/netfw"
	"github.com/samsampour/panjereh/internal/profile"
)

// Options configure the daemon.
type Options struct {
	StateDir string // state.json lives here
	RunDir   string // socket and core configs
	Socket   string
	// Group may use the socket (and the web UI through "panjereh gui").
	Group   string
	Version string
	Web     fs.FS
}

// DefaultOptions picks system paths as root and per-user paths otherwise.
func DefaultOptions() Options {
	o := Options{Group: "panjereh"}
	if os.Geteuid() == 0 {
		o.StateDir, o.RunDir = "/var/lib/panjereh", "/run/panjereh"
	} else {
		home, _ := os.UserHomeDir()
		o.StateDir = filepath.Join(home, ".local", "state", "panjereh")
		rd := os.Getenv("XDG_RUNTIME_DIR")
		if rd == "" {
			rd = filepath.Join(os.TempDir(), "panjereh-"+strconv.Itoa(os.Getuid()))
		}
		o.RunDir = filepath.Join(rd, "panjereh")
	}
	o.Socket = filepath.Join(o.RunDir, "panjereh.sock")
	return o
}

// Daemon is the running service.
type Daemon struct {
	opt   Options
	store *Store
	logs  *core.LogRing
	root  bool

	connMu sync.Mutex // serialises connect / disconnect

	mu          sync.Mutex
	state       string
	errMsg      string
	since       time.Time
	profileID   string
	profileName string
	sess        *session
	up, down    int64
	upRate      int64
	downRate    int64
	coreVersion string

	authMu   sync.Mutex
	codes    map[string]time.Time
	sessions map[string]time.Time
	uiPort   int
}

// New opens the state and prepares the daemon.
func New(opt Options) (*Daemon, error) {
	if err := os.MkdirAll(opt.StateDir, 0o700); err != nil {
		return nil, err
	}
	st, err := OpenStore(filepath.Join(opt.StateDir, "state.json"))
	if err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	return &Daemon{
		opt: opt, store: st, logs: core.NewLogRing(2000), root: os.Geteuid() == 0,
		state: api.StateDisconnected, codes: map[string]time.Time{}, sessions: map[string]time.Time{},
	}, nil
}

func (d *Daemon) logf(src, format string, args ...any) {
	line := time.Now().Format("15:04:05") + " [" + src + "] " + fmt.Sprintf(format, args...)
	d.logs.Add(line)
	fmt.Fprintln(os.Stderr, line)
}

func (d *Daemon) logger(src string) func(string, ...any) {
	return func(format string, args ...any) { d.logf(src, format, args...) }
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Run serves until ctx ends, then disconnects.
func (d *Daemon) Run(ctx context.Context) error {
	if err := os.MkdirAll(d.opt.RunDir, 0o755); err != nil {
		return err
	}
	var set profile.Settings
	d.store.View(func(st *State) { set = st.Settings })

	if bin, err := core.FindBinary("sing-box"); err == nil {
		d.coreVersion = core.Version(bin)
	} else {
		d.logf("daemon", "warning: %v", err)
	}

	// Kill-switch rules still in place mean the last run died while
	// connected (a clean stop removes them). Clearing them would leak
	// exactly when the user asked not to, so keep blocking and reconnect.
	crashed := d.root && set.KillSwitch && set.LastProfile != "" && netfw.KillSwitchActive()
	resume := (set.AutoConnect || crashed) && set.LastProfile != ""
	if crashed {
		d.logf("daemon", "the last session ended without a disconnect; kill switch stays on, reconnecting")
	}
	if d.root && !resume {
		_ = netfw.DisableKillSwitch()
		netfw.DelMarkRule()
	}

	unixLn, err := d.listenUnix()
	if err != nil {
		return err
	}
	mux := d.routes()
	srvs := []*http.Server{{Handler: d.unixHandler(mux)}}
	go srvs[0].Serve(unixLn)

	d.uiPort = set.UIPort
	if ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(set.UIPort))); err != nil {
		d.logf("daemon", "web UI disabled: %v", err)
	} else {
		web := &http.Server{Handler: d.webHandler(mux), ReadHeaderTimeout: 10 * time.Second}
		srvs = append(srvs, web)
		go web.Serve(ln)
	}
	d.logf("daemon", "panjereh %s started (socket %s, UI http://127.0.0.1:%d, root=%v)", d.opt.Version, d.opt.Socket, set.UIPort, d.root)

	if resume {
		go func() {
			if err := d.Connect(set.LastProfile); err != nil {
				d.logf("daemon", "auto-connect: %v", err)
			}
		}()
	}
	go d.statsLoop(ctx)
	go d.subLoop(ctx)

	<-ctx.Done()
	d.logf("daemon", "stopping")
	_ = d.Disconnect()
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, s := range srvs {
		_ = s.Shutdown(sctx)
	}
	os.Remove(d.opt.Socket)
	return nil
}

func (d *Daemon) listenUnix() (net.Listener, error) {
	_ = os.Remove(d.opt.Socket)
	ln, err := net.Listen("unix", d.opt.Socket)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", d.opt.Socket, err)
	}
	mode := os.FileMode(0o600)
	if d.root && d.opt.Group != "" {
		if g, err := user.LookupGroup(d.opt.Group); err == nil {
			gid, _ := strconv.Atoi(g.Gid)
			if err := os.Chown(d.opt.Socket, 0, gid); err == nil {
				mode = 0o660
			}
		} else {
			d.logf("daemon", "group %q not found: only root can use the socket", d.opt.Group)
		}
	}
	if err := os.Chmod(d.opt.Socket, mode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func (d *Daemon) setState(state string, p *profile.Profile, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.state != state {
		d.since = time.Now()
	}
	d.state = state
	if p != nil {
		d.profileID, d.profileName = p.ID, p.Name
	}
	if state == api.StateDisconnected {
		d.profileID, d.profileName = "", ""
		d.upRate, d.downRate = 0, 0
	}
	d.errMsg = ""
	if err != nil {
		d.errMsg = err.Error()
	}
}

// Status reports the current state.
func (d *Daemon) Status() api.Status {
	var set profile.Settings
	d.store.View(func(st *State) { set = st.Settings })
	d.mu.Lock()
	defer d.mu.Unlock()
	s := api.Status{
		State: d.state, ProfileID: d.profileID, ProfileName: d.profileName, Since: d.since,
		Error: d.errMsg, Mode: set.Mode, Up: d.up, Down: d.down, UpRate: d.upRate, DownRate: d.downRate,
		Version: d.opt.Version, Core: d.coreVersion, Root: d.root,
	}
	if d.sess != nil {
		s.Mode = d.sess.set.Mode
	}
	if d.state != api.StateDisconnected {
		s.ProxyAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(set.ProxyPort))
	}
	if d.root {
		s.KillSwitch = netfw.KillSwitchActive()
	}
	return s
}

func (d *Daemon) statsLoop(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var last core.Traffic
	var lastSess *session
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		d.mu.Lock()
		s := d.sess
		d.mu.Unlock()
		if s == nil || s.clash == "" {
			lastSess = nil
			continue
		}
		tr, err := core.ReadTraffic(ctx, s.clash, s.secret)
		if err != nil {
			continue
		}
		d.mu.Lock()
		if lastSess == s && tr.Up >= last.Up && tr.Down >= last.Down {
			d.upRate, d.downRate = tr.Up-last.Up, tr.Down-last.Down
		}
		d.up, d.down = tr.Up, tr.Down
		d.mu.Unlock()
		last, lastSess = tr, s
	}
}

var errNoProfile = errors.New("no such profile")
