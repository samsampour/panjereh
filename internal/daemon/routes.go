package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/samsampour/panjereh/internal/api"
	"github.com/samsampour/panjereh/internal/importer"
	"github.com/samsampour/panjereh/internal/profile"
	"github.com/samsampour/panjereh/internal/sub"
)

type ctxKey int

const unixKey ctxKey = 1

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, api.Error{Error: err.Error()})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<20))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("bad request: %w", err)
	}
	return nil
}

func (d *Daemon) routes() *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, d.Status())
	})
	m.HandleFunc("GET /api/profiles", func(w http.ResponseWriter, r *http.Request) {
		var ps []*profile.Profile
		d.store.View(func(st *State) { ps = st.Profiles })
		if ps == nil {
			ps = []*profile.Profile{}
		}
		writeJSON(w, 200, ps)
	})
	m.HandleFunc("POST /api/profiles", d.saveProfile)
	m.HandleFunc("DELETE /api/profiles/{id}", d.deleteProfile)
	m.HandleFunc("GET /api/profiles/{id}/link", func(w http.ResponseWriter, r *http.Request) {
		var p *profile.Profile
		d.store.View(func(st *State) { p = st.profile(r.PathValue("id")) })
		if p == nil {
			fail(w, 404, errNoProfile)
			return
		}
		link, err := importer.ToLink(p)
		if err != nil {
			fail(w, 400, err)
			return
		}
		writeJSON(w, 200, api.LinkResult{Link: link})
	})
	m.HandleFunc("POST /api/import", d.importText)
	m.HandleFunc("POST /api/connect", func(w http.ResponseWriter, r *http.Request) {
		var req api.IDRequest
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, err)
			return
		}
		if err := d.Connect(req.ID); err != nil {
			fail(w, 502, err)
			return
		}
		writeJSON(w, 200, d.Status())
	})
	m.HandleFunc("POST /api/disconnect", func(w http.ResponseWriter, r *http.Request) {
		_ = d.Disconnect()
		writeJSON(w, 200, d.Status())
	})
	m.HandleFunc("POST /api/ping", d.ping)
	m.HandleFunc("POST /api/test", d.test)
	m.HandleFunc("GET /api/settings", func(w http.ResponseWriter, r *http.Request) {
		var s profile.Settings
		d.store.View(func(st *State) { s = st.Settings })
		writeJSON(w, 200, s)
	})
	m.HandleFunc("PUT /api/settings", d.putSettings)
	m.HandleFunc("GET /api/subs", func(w http.ResponseWriter, r *http.Request) {
		var subs []*profile.Subscription
		d.store.View(func(st *State) { subs = st.Subs })
		if subs == nil {
			subs = []*profile.Subscription{}
		}
		writeJSON(w, 200, subs)
	})
	m.HandleFunc("POST /api/subs", d.addSub)
	m.HandleFunc("POST /api/subs/{id}/update", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if id == "all" {
			var ids []string
			d.store.View(func(st *State) {
				for _, s := range st.Subs {
					ids = append(ids, s.ID)
				}
			})
			var errs []string
			for _, id := range ids {
				if _, err := d.updateSub(r.Context(), id); err != nil {
					errs = append(errs, err.Error())
				}
			}
			writeJSON(w, 200, api.ImportResult{Errors: errs})
			return
		}
		n, err := d.updateSub(r.Context(), id)
		if err != nil {
			fail(w, 502, err)
			return
		}
		writeJSON(w, 200, api.ImportResult{Added: n})
	})
	m.HandleFunc("DELETE /api/subs/{id}", d.deleteSub)
	m.HandleFunc("GET /api/logs", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		if n <= 0 {
			n = 300
		}
		lines, seq := d.logs.Last(n)
		writeJSON(w, 200, api.Logs{Lines: lines, Seq: seq})
	})
	m.HandleFunc("GET /api/apps", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, listApps())
	})
	m.HandleFunc("POST /api/ui-code", func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(unixKey) == nil {
			fail(w, 403, errors.New("only through the local socket"))
			return
		}
		code := randomHex(16)
		d.authMu.Lock()
		d.codes[code] = time.Now().Add(2 * time.Minute)
		d.authMu.Unlock()
		writeJSON(w, 200, api.UICode{URL: fmt.Sprintf("http://127.0.0.1:%d/login?code=%s", d.uiPort, code)})
	})
	return m
}

func validProfile(p *profile.Profile) error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("name is empty")
	}
	switch {
	case p.SSH != nil:
		s := p.SSH
		if s.Host == "" || s.User == "" || s.Port <= 0 || s.Port > 65535 {
			return errors.New("SSH needs host, port and user name")
		}
		if s.Password == "" && s.PrivateKey == "" {
			return errors.New("SSH needs a password or a private key")
		}
		if s.ProxyHost != "" && (s.ProxyPort <= 0 || s.ProxyPort > 65535) {
			return errors.New("proxy port is not valid")
		}
		if s.UDPGW < 0 || s.UDPGW > 65535 {
			return errors.New("UDPGW port is not valid")
		}
		p.Kind = profile.KindSSH
	case p.Proxy != nil:
		if p.Proxy.Server == "" || p.Proxy.Port <= 0 || p.Proxy.Port > 65535 {
			return errors.New("server and port are required")
		}
	case p.WireGuard != nil, len(p.Raw) > 0:
	default:
		return errors.New("profile has no server")
	}
	return nil
}

func (d *Daemon) saveProfile(w http.ResponseWriter, r *http.Request) {
	var p profile.Profile
	if err := readJSON(r, &p); err != nil {
		fail(w, 400, err)
		return
	}
	if err := validProfile(&p); err != nil {
		fail(w, 400, err)
		return
	}
	err := d.store.Update(func(st *State) error {
		if p.ID == "" {
			p.ID = profile.NewID()
			p.Added = time.Now()
			st.Profiles = append(st.Profiles, &p)
			return nil
		}
		for i, old := range st.Profiles {
			if old.ID == p.ID {
				p.Added, p.Group = old.Added, old.Group
				st.Profiles[i] = &p
				return nil
			}
		}
		return errNoProfile
	})
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, 200, &p)
}

func (d *Daemon) deleteProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d.mu.Lock()
	active := d.sess != nil && d.sess.p.ID == id
	d.mu.Unlock()
	if active {
		_ = d.Disconnect()
	}
	err := d.store.Update(func(st *State) error {
		for i, p := range st.Profiles {
			if p.ID == id {
				st.Profiles = append(st.Profiles[:i], st.Profiles[i+1:]...)
				return nil
			}
		}
		return errNoProfile
	})
	if err != nil {
		fail(w, 404, err)
		return
	}
	writeJSON(w, 200, struct{}{})
}

func (d *Daemon) importText(w http.ResponseWriter, r *http.Request) {
	var req api.ImportRequest
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, err)
		return
	}
	res := importer.Parse(req.Text)
	out := api.ImportResult{}
	for _, e := range res.Errors {
		out.Errors = append(out.Errors, e.Error())
	}
	now := time.Now()
	if len(res.Profiles) > 0 {
		err := d.store.Update(func(st *State) error {
			for _, p := range res.Profiles {
				p.ID, p.Added = profile.NewID(), now
				st.Profiles = append(st.Profiles, p)
			}
			return nil
		})
		if err != nil {
			fail(w, 500, err)
			return
		}
		out.Added = len(res.Profiles)
	}
	for _, u := range res.SubURLs {
		n, err := d.subscribe(r.Context(), api.SubRequest{URL: u})
		if err != nil {
			out.Errors = append(out.Errors, u+": "+err.Error())
			continue
		}
		out.Subs++
		out.Added += n
	}
	if out.Added == 0 && out.Subs == 0 && len(out.Errors) == 0 {
		out.Errors = append(out.Errors, "nothing to import was found")
	}
	writeJSON(w, 200, out)
}

func (d *Daemon) putSettings(w http.ResponseWriter, r *http.Request) {
	var s profile.Settings
	if err := readJSON(r, &s); err != nil {
		fail(w, 400, err)
		return
	}
	s.Normalize()
	if s.Mode == profile.ModeTUN && !d.root {
		fail(w, 400, errors.New("TUN mode needs the service running as root"))
		return
	}
	var old profile.Settings
	err := d.store.Update(func(st *State) error {
		old = st.Settings
		s.LastProfile = st.Settings.LastProfile
		st.Settings = s
		return nil
	})
	if err != nil {
		fail(w, 500, err)
		return
	}
	// Apply to a running connection by reconnecting.
	old.LastProfile, old.AutoConnect, old.UIPort = s.LastProfile, s.AutoConnect, s.UIPort
	d.mu.Lock()
	running := d.sess
	d.mu.Unlock()
	if running != nil && !sameSettings(old, s) {
		id := running.p.ID
		go func() {
			if err := d.Connect(id); err != nil {
				d.logf("daemon", "reconnect after settings change: %v", err)
			}
		}()
	}
	writeJSON(w, 200, s)
}

func sameSettings(a, b profile.Settings) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func (d *Daemon) ping(w http.ResponseWriter, r *http.Request) {
	var req api.PingRequest
	if r.ContentLength != 0 {
		if err := readJSON(r, &req); err != nil {
			fail(w, 400, err)
			return
		}
	}
	var ps []*profile.Profile
	d.store.View(func(st *State) { ps = st.Profiles })
	want := map[string]bool{}
	for _, id := range req.IDs {
		want[id] = true
	}
	res := api.PingResult{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, p := range ps {
		if len(want) > 0 && !want[p.ID] {
			continue
		}
		wg.Add(1)
		go func(p *profile.Profile) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ms := tcpPing(r.Context(), p)
			mu.Lock()
			res[p.ID] = ms
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	_ = d.store.Update(func(st *State) error {
		for _, p := range st.Profiles {
			if ms, ok := res[p.ID]; ok {
				p.PingMS = ms
			}
		}
		return nil
	})
	writeJSON(w, 200, res)
}

func udpOnly(p *profile.Profile) bool {
	if p.WireGuard != nil {
		return true
	}
	switch p.Kind {
	case profile.KindHysteria2, profile.KindTUIC:
		return true
	}
	if p.Proxy != nil && (p.Proxy.Network == "kcp" || p.Proxy.Network == "quic") {
		return true
	}
	return false
}

// tcpPing measures the TCP handshake to the first hop: -1 failed, -2
// not measurable (UDP protocols).
func tcpPing(ctx context.Context, p *profile.Profile) int {
	if udpOnly(p) {
		return -2
	}
	addr := p.Address()
	if addr == "" {
		return -1
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	start := time.Now()
	var dl net.Dialer
	c, err := dl.DialContext(ctx, "tcp", addr)
	if err != nil {
		return -1
	}
	c.Close()
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms
}

// test fetches a small page through the local proxy.
func (d *Daemon) test(w http.ResponseWriter, r *http.Request) {
	st := d.Status()
	if st.ProxyAddr == "" {
		writeJSON(w, 200, api.TestResult{MS: -1, Error: "not connected"})
		return
	}
	px, _ := url.Parse("socks5h://" + st.ProxyAddr)
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(px), DisableKeepAlives: true}}
	start := time.Now()
	resp, err := hc.Get("http://cp.cloudflare.com/generate_204")
	if err != nil {
		writeJSON(w, 200, api.TestResult{MS: -1, Error: err.Error()})
		return
	}
	resp.Body.Close()
	writeJSON(w, 200, api.TestResult{MS: int(time.Since(start).Milliseconds())})
}

func (d *Daemon) addSub(w http.ResponseWriter, r *http.Request) {
	var req api.SubRequest
	if err := readJSON(r, &req); err != nil {
		fail(w, 400, err)
		return
	}
	n, err := d.subscribe(r.Context(), req)
	if err != nil {
		fail(w, 502, err)
		return
	}
	writeJSON(w, 200, api.ImportResult{Added: n, Subs: 1})
}

func (d *Daemon) subscribe(ctx context.Context, req api.SubRequest) (int, error) {
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return 0, errors.New("subscription URL must start with http:// or https://")
	}
	s := &profile.Subscription{ID: profile.NewID(), URL: u.String(), Name: req.Name, UserAgent: req.UserAgent, IntervalHours: 12}
	if s.Name == "" {
		s.Name = u.Host
	}
	exists := false
	d.store.View(func(st *State) {
		for _, x := range st.Subs {
			if x.URL == s.URL {
				exists = true
				s.ID = x.ID
			}
		}
	})
	if !exists {
		if err := d.store.Update(func(st *State) error {
			st.Subs = append(st.Subs, s)
			return nil
		}); err != nil {
			return 0, err
		}
	}
	return d.updateSub(ctx, s.ID)
}

// updateSub downloads a subscription and replaces its profiles, keeping
// the ids of servers that are still there.
func (d *Daemon) updateSub(ctx context.Context, id string) (int, error) {
	var s *profile.Subscription
	d.store.View(func(st *State) { s = st.sub(id) })
	if s == nil {
		return 0, errors.New("no such subscription")
	}
	f, err := sub.Fetch(ctx, http.DefaultClient, s.URL, s.UserAgent)
	if err != nil {
		_ = d.store.Update(func(st *State) error {
			if x := st.sub(id); x != nil {
				x.Error = err.Error()
			}
			return nil
		})
		d.logf("sub", "%s: %v", s.Name, err)
		return 0, err
	}
	key := func(p *profile.Profile) string { return string(p.Kind) + "|" + p.Address() + "|" + p.Name }
	err = d.store.Update(func(st *State) error {
		old := map[string]*profile.Profile{}
		var keep []*profile.Profile
		for _, p := range st.Profiles {
			if p.Group == id {
				old[key(p)] = p
			} else {
				keep = append(keep, p)
			}
		}
		now := time.Now()
		for _, p := range f.Profiles {
			p.Group = id
			if o, ok := old[key(p)]; ok {
				p.ID, p.Added, p.PingMS = o.ID, o.Added, o.PingMS
				if p.SSH != nil && o.SSH != nil && p.SSH.HostKey == "" {
					p.SSH.HostKey = o.SSH.HostKey
				}
			} else {
				p.ID, p.Added = profile.NewID(), now
			}
			keep = append(keep, p)
		}
		st.Profiles = keep
		if x := st.sub(id); x != nil {
			x.Updated, x.Error = now, ""
			x.Upload, x.Download, x.Total, x.Expire = f.Info.Upload, f.Info.Download, f.Info.Total, f.Info.Expire
			if f.Info.IntervalHours > 0 {
				x.IntervalHours = f.Info.IntervalHours
			}
			if f.Title != "" && x.Name == hostOf(x.URL) {
				x.Name = f.Title
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	d.logf("sub", "%s: %d servers", s.Name, len(f.Profiles))
	return len(f.Profiles), nil
}

func hostOf(u string) string {
	x, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return x.Host
}

func (d *Daemon) deleteSub(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := d.store.Update(func(st *State) error {
		found := false
		var subs []*profile.Subscription
		for _, s := range st.Subs {
			if s.ID == id {
				found = true
			} else {
				subs = append(subs, s)
			}
		}
		if !found {
			return errors.New("no such subscription")
		}
		st.Subs = subs
		var keep []*profile.Profile
		for _, p := range st.Profiles {
			if p.Group != id {
				keep = append(keep, p)
			}
		}
		st.Profiles = keep
		return nil
	})
	if err != nil {
		fail(w, 404, err)
		return
	}
	writeJSON(w, 200, struct{}{})
}

// subLoop refreshes subscriptions whose interval has passed.
func (d *Daemon) subLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var due []string
		d.store.View(func(st *State) {
			for _, s := range st.Subs {
				if s.IntervalHours > 0 && time.Since(s.Updated) > time.Duration(s.IntervalHours)*time.Hour {
					due = append(due, s.ID)
				}
			}
		})
		for _, id := range due {
			_, _ = d.updateSub(ctx, id)
		}
	}
}

func (d *Daemon) unixHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), unixKey, true)))
	})
}

// webHandler serves the UI on localhost. API calls need the session
// cookie from /login (opened by "panjereh gui"), state changes need the
// X-Panjereh header (no other site can send it), and the Host header must
// be ours (blocks DNS rebinding).
func (d *Daemon) webHandler(api_ http.Handler) http.Handler {
	var files http.Handler
	if d.opt.Web != nil {
		files = http.FileServer(http.FS(d.opt.Web))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !d.hostOK(r.Host) {
			http.Error(w, "bad host", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; frame-ancestors 'none'")
		switch {
		case r.URL.Path == "/login":
			d.login(w, r)
		case strings.HasPrefix(r.URL.Path, "/api/"):
			if !d.sessionOK(r) {
				fail(w, http.StatusUnauthorized, errors.New("not logged in: open the app with \"panjereh gui\""))
				return
			}
			if r.Method != http.MethodGet && r.Header.Get("X-Panjereh") != "1" {
				fail(w, http.StatusForbidden, errors.New("missing X-Panjereh header"))
				return
			}
			api_.ServeHTTP(w, r)
		case files != nil:
			files.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

func (d *Daemon) hostOK(host string) bool {
	p := strconv.Itoa(d.uiPort)
	switch host {
	case "127.0.0.1:" + p, "localhost:" + p, "[::1]:" + p:
		return true
	}
	return false
}

const cookieName = "panjereh_session"

func (d *Daemon) login(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	d.authMu.Lock()
	exp, ok := d.codes[code]
	delete(d.codes, code)
	d.authMu.Unlock()
	if !ok || time.Now().After(exp) {
		http.Error(w, "This login link has expired. Open the app again (panjereh gui).", http.StatusUnauthorized)
		return
	}
	tok := randomHex(32)
	d.authMu.Lock()
	d.sessions[tok] = time.Now().Add(7 * 24 * time.Hour)
	d.authMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: 7 * 24 * 3600})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (d *Daemon) sessionOK(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	d.authMu.Lock()
	defer d.authMu.Unlock()
	exp, ok := d.sessions[c.Value]
	return ok && time.Now().Before(exp)
}

