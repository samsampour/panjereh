// Command panjereh is a VPN client for Linux: SSH tunnels with payload /
// SNI / proxy / UDPGW, V2Ray-family share links, subscriptions, kill
// switch and per-app routing. "panjereh daemon" is the service; every
// other command talks to it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/samsampour/panjereh/internal/api"
	"github.com/samsampour/panjereh/internal/daemon"
	"github.com/samsampour/panjereh/internal/payload"
	"github.com/samsampour/panjereh/internal/profile"
	"github.com/samsampour/panjereh/internal/web"
)

var version = "dev"

const usage = `panjereh — VPN client for Linux (SSH, V2Ray links, subscriptions)

Connection:
  panjereh status                       show the connection
  panjereh connect <profile>            connect (number, name or id from "list")
  panjereh disconnect                   disconnect
  panjereh test                         load a page through the tunnel
  panjereh logs [-f] [-n 200]           show the log

Profiles:
  panjereh list                         list profiles
  panjereh import <link|file|url|->...  import links, subscription URLs, files
  panjereh add-ssh --host H --user U --pass P [options]   add an SSH account
  panjereh rm <profile>...              delete profiles
  panjereh ping [profile...]            TCP latency of profiles
  panjereh export <profile>             print the share link
  panjereh trust <profile>              forget the saved SSH server key

Subscriptions:
  panjereh sub add <url> [--name N]     add and download
  panjereh sub list | update [id|all] | rm <id>

Settings:
  panjereh settings                     show all settings
  panjereh set <key> <value>            keys: mode tun|proxy, killswitch on|off,
                                        lan on|off, proxy-port N, share on|off,
                                        dns 1.1.1.1|tls://..|https://..,
                                        dns-strategy ipv4_only|prefer_ipv4|..,
                                        bypass-iran on|off, bypass-domains a,b,
                                        bypass-ips cidr,.., autoconnect on|off,
                                        mtu N, log-level warn|info|debug, ui-port N
  panjereh killswitch on|off
  panjereh split off|bypass|only        per-app routing mode
  panjereh split add|rm <app>...        app = process name (firefox) or full path
  panjereh split list | apps            show the list / installed and running apps

Other:
  panjereh gui                          open the graphical interface
  panjereh daemon                       run the service (systemd does this)
  panjereh version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "daemon":
		err = runDaemon(args)
	case "version", "--version", "-v":
		fmt.Println("panjereh", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		c, derr := api.Dial(os.Getenv("PANJEREH_SOCKET"))
		if derr != nil {
			err = derr
			break
		}
		err = runClient(c, cmd, args)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "panjereh:", err)
		if cmd == "gui" || cmd == "ui" {
			// Started from the app menu there is no terminal to read this.
			if path, e := exec.LookPath("notify-send"); e == nil {
				exec.Command(path, "-i", "panjereh", "Panjereh", err.Error()).Run()
			}
		}
		os.Exit(1)
	}
}

func runDaemon(args []string) error {
	opt := daemon.DefaultOptions()
	fs := flag.NewFlagSet("daemon", flag.ExitOnError)
	fs.StringVar(&opt.StateDir, "state-dir", opt.StateDir, "where profiles and settings are kept")
	fs.StringVar(&opt.RunDir, "run-dir", opt.RunDir, "socket and runtime files")
	fs.StringVar(&opt.Group, "group", opt.Group, "group allowed to use the socket")
	fs.Parse(args)
	opt.Socket = opt.RunDir + "/panjereh.sock"
	opt.Version = version
	opt.Web = web.FS()
	d, err := daemon.New(opt)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return d.Run(ctx)
}

func runClient(c *api.Client, cmd string, args []string) error {
	switch cmd {
	case "status", "st":
		return status(c)
	case "list", "ls":
		return list(c)
	case "connect", "up", "c":
		if len(args) != 1 {
			return errors.New("usage: panjereh connect <profile>")
		}
		p, err := resolve(c, args[0])
		if err != nil {
			return err
		}
		fmt.Printf("connecting to %s ...\n", p.Name)
		if err := c.Do("POST", "/api/connect", api.IDRequest{ID: p.ID}, nil); err != nil {
			return err
		}
		return status(c)
	case "disconnect", "down", "d":
		if err := c.Do("POST", "/api/disconnect", nil, nil); err != nil {
			return err
		}
		fmt.Println("disconnected")
		return nil
	case "test":
		var r api.TestResult
		if err := c.Do("POST", "/api/test", nil, &r); err != nil {
			return err
		}
		if r.Error != "" {
			return errors.New(r.Error)
		}
		fmt.Printf("OK, %d ms\n", r.MS)
		return nil
	case "import":
		return importCmd(c, args)
	case "add-ssh":
		return addSSH(c, args)
	case "rm", "remove", "delete":
		for _, a := range args {
			p, err := resolve(c, a)
			if err != nil {
				return err
			}
			if err := c.Do("DELETE", "/api/profiles/"+p.ID, nil, nil); err != nil {
				return err
			}
			fmt.Println("deleted", p.Name)
		}
		return nil
	case "ping":
		return ping(c, args)
	case "export":
		if len(args) != 1 {
			return errors.New("usage: panjereh export <profile>")
		}
		p, err := resolve(c, args[0])
		if err != nil {
			return err
		}
		var r api.LinkResult
		if err := c.Do("GET", "/api/profiles/"+p.ID+"/link", nil, &r); err != nil {
			return err
		}
		fmt.Println(r.Link)
		return nil
	case "trust":
		if len(args) != 1 {
			return errors.New("usage: panjereh trust <profile>")
		}
		p, err := resolve(c, args[0])
		if err != nil {
			return err
		}
		if p.SSH == nil {
			return errors.New("not an SSH profile")
		}
		p.SSH.HostKey = ""
		if err := c.Do("POST", "/api/profiles", p, nil); err != nil {
			return err
		}
		fmt.Println("the next connection will trust the server key it sees")
		return nil
	case "sub":
		return subCmd(c, args)
	case "settings":
		var s api.Settings
		if err := c.Do("GET", "/api/settings", nil, &s); err != nil {
			return err
		}
		printSettings(s)
		return nil
	case "set":
		if len(args) < 2 {
			return errors.New("usage: panjereh set <key> <value>")
		}
		return set(c, args[0], strings.Join(args[1:], " "))
	case "killswitch", "ks":
		if len(args) != 1 {
			return errors.New("usage: panjereh killswitch on|off")
		}
		return set(c, "killswitch", args[0])
	case "split":
		return split(c, args)
	case "logs", "log":
		return logs(c, args)
	case "gui", "ui":
		return gui(c)
	}
	return fmt.Errorf("unknown command %q (see panjereh help)", cmd)
}

func profiles(c *api.Client) ([]*api.Profile, error) {
	var ps []*api.Profile
	err := c.Do("GET", "/api/profiles", nil, &ps)
	return ps, err
}

// resolve finds a profile by list number, id, id prefix or name.
func resolve(c *api.Client, ref string) (*api.Profile, error) {
	ps, err := profiles(c)
	if err != nil {
		return nil, err
	}
	if n, err := strconv.Atoi(ref); err == nil && n >= 1 && n <= len(ps) {
		return ps[n-1], nil
	}
	var hits []*api.Profile
	for _, p := range ps {
		if p.ID == ref || strings.EqualFold(p.Name, ref) {
			return p, nil
		}
		if strings.HasPrefix(p.ID, ref) || strings.Contains(strings.ToLower(p.Name), strings.ToLower(ref)) {
			hits = append(hits, p)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0], nil
	case 0:
		return nil, fmt.Errorf("no profile matches %q (see panjereh list)", ref)
	}
	return nil, fmt.Errorf("%q matches %d profiles; use the number from panjereh list", ref, len(hits))
}

func human(n int64) string {
	const k = 1024
	switch {
	case n >= k*k*k:
		return fmt.Sprintf("%.2f GB", float64(n)/(k*k*k))
	case n >= k*k:
		return fmt.Sprintf("%.1f MB", float64(n)/(k*k))
	case n >= k:
		return fmt.Sprintf("%.0f KB", float64(n)/k)
	}
	return fmt.Sprintf("%d B", n)
}

func status(c *api.Client) error {
	var s api.Status
	if err := c.Do("GET", "/api/status", nil, &s); err != nil {
		return err
	}
	fmt.Printf("state:       %s\n", s.State)
	if s.ProfileName != "" {
		fmt.Printf("profile:     %s\n", s.ProfileName)
	}
	if s.State != api.StateDisconnected {
		fmt.Printf("since:       %s\n", s.Since.Local().Format("15:04:05"))
		fmt.Printf("mode:        %s (local proxy %s)\n", s.Mode, s.ProxyAddr)
		fmt.Printf("traffic:     up %s  down %s   (%s/s up, %s/s down)\n", human(s.Up), human(s.Down), human(s.UpRate), human(s.DownRate))
	}
	if s.KillSwitch {
		fmt.Println("kill switch: active")
	}
	if s.Error != "" {
		fmt.Printf("error:       %s\n", s.Error)
	}
	return nil
}

func pingText(ms int) string {
	switch {
	case ms == 0:
		return ""
	case ms == -1:
		return "fail"
	case ms == -2:
		return "udp"
	}
	return strconv.Itoa(ms) + " ms"
}

func list(c *api.Client) error {
	ps, err := profiles(c)
	if err != nil {
		return err
	}
	if len(ps) == 0 {
		fmt.Println("no profiles yet: panjereh import <link> or panjereh add-ssh ...")
		return nil
	}
	var s api.Status
	_ = c.Do("GET", "/api/status", nil, &s)
	var subs []*api.Subscription
	_ = c.Do("GET", "/api/subs", nil, &subs)
	subName := map[string]string{}
	for _, x := range subs {
		subName[x.ID] = x.Name
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "#\t\tNAME\tTYPE\tADDRESS\tPING\tGROUP")
	for i, p := range ps {
		mark := ""
		if p.ID == s.ProfileID && s.State != api.StateDisconnected {
			mark = "*"
		}
		kind := string(p.Kind)
		if p.SSH != nil {
			switch {
			case p.SSH.DNSTT != nil:
				kind += "+dnstt"
			case p.SSH.TLS && p.SSH.Payload != "":
				kind += "+tls+payload"
			case p.SSH.TLS:
				kind += "+tls"
			case p.SSH.ProxyHost != "":
				kind += "+proxy"
			case p.SSH.Payload != "":
				kind += "+payload"
			}
		} else if p.Proxy != nil && p.Proxy.Network != "" && p.Proxy.Network != "tcp" {
			kind += "+" + p.Proxy.Network
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", i+1, mark, p.Name, kind, p.Address(), pingText(p.PingMS), subName[p.Group])
	}
	return tw.Flush()
}

func importCmd(c *api.Client, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: panjereh import <link|file|subscription url|->...")
	}
	var text strings.Builder
	for _, a := range args {
		switch {
		case a == "-":
			b, err := io.ReadAll(os.Stdin)
			if err != nil {
				return err
			}
			text.Write(b)
		case !strings.Contains(a, "://"):
			if b, err := os.ReadFile(a); err == nil {
				text.Write(b)
			} else {
				text.WriteString(a)
			}
		default:
			text.WriteString(a)
		}
		text.WriteString("\n")
	}
	var r api.ImportResult
	if err := c.Do("POST", "/api/import", api.ImportRequest{Text: text.String()}, &r); err != nil {
		return err
	}
	fmt.Printf("imported %d profile(s)", r.Added)
	if r.Subs > 0 {
		fmt.Printf(", %d subscription(s)", r.Subs)
	}
	fmt.Println()
	for _, e := range r.Errors {
		fmt.Println("  skipped:", e)
	}
	if r.Added == 0 && len(r.Errors) > 0 {
		return errors.New("nothing imported")
	}
	return nil
}

func addSSH(c *api.Client, args []string) error {
	fs := flag.NewFlagSet("add-ssh", flag.ContinueOnError)
	name := fs.String("name", "", "profile name")
	host := fs.String("host", "", "SSH server address")
	port := fs.Int("port", 22, "SSH port")
	user := fs.String("user", "", "user name")
	pass := fs.String("pass", "", "password")
	keyFile := fs.String("key-file", "", "private key file (instead of a password)")
	tls := fs.Bool("tls", false, "wrap in TLS (SSL/stunnel)")
	sni := fs.String("sni", "", "TLS server name (turns on --tls)")
	pl := fs.String("payload", "", "payload template, e.g. 'GET / HTTP/1.1[crlf]Host: x[crlf][crlf]'")
	ws := fs.Bool("ws", false, "use the WebSocket upgrade payload")
	proxy := fs.String("proxy", "", "remote HTTP proxy host:port")
	udpgw := fs.Int("udpgw", 0, "badvpn-udpgw port on the server (often 7300) for UDP")
	conns := fs.Int("connections", 1, "parallel SSH connections (1-8)")
	dnsttDomain := fs.String("dnstt-domain", "", "DNSTT (SlowDNS) tunnel domain")
	dnsttKey := fs.String("dnstt-pubkey", "", "DNSTT server public key")
	dnsttRes := fs.String("dnstt-resolver", "udp:8.8.8.8:53", "DNSTT resolver: udp:IP:53, dot:host:853, doh:https://...")
	skipKey := fs.Bool("skip-host-key", false, "accept any server key (not recommended)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s := &profile.SSH{Host: *host, Port: *port, User: *user, Password: *pass, TLS: *tls || *sni != "",
		SNI: *sni, Payload: *pl, UDPGW: *udpgw, Connections: *conns, SkipHostKey: *skipKey}
	if *ws && s.Payload == "" {
		s.Payload = payload.WebSocketPreset
	}
	if *keyFile != "" {
		b, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		s.PrivateKey = string(b)
	}
	if *proxy != "" {
		h, p, ok := strings.Cut(*proxy, ":")
		n, err := strconv.Atoi(p)
		if !ok || err != nil {
			return errors.New("--proxy must be host:port")
		}
		s.ProxyHost, s.ProxyPort = h, n
	}
	if *dnsttDomain != "" {
		s.DNSTT = &profile.DNSTT{Domain: *dnsttDomain, PubKey: *dnsttKey, Resolver: *dnsttRes}
	}
	p := &api.Profile{Name: *name, Kind: profile.KindSSH, SSH: s}
	if p.Name == "" {
		p.Name = "SSH " + *host
	}
	var out api.Profile
	if err := c.Do("POST", "/api/profiles", p, &out); err != nil {
		return err
	}
	fmt.Printf("added %q (id %s)\n", out.Name, out.ID)
	return nil
}

func ping(c *api.Client, args []string) error {
	var req api.PingRequest
	for _, a := range args {
		p, err := resolve(c, a)
		if err != nil {
			return err
		}
		req.IDs = append(req.IDs, p.ID)
	}
	var r api.PingResult
	if err := c.Do("POST", "/api/ping", req, &r); err != nil {
		return err
	}
	return list(c)
}

func subCmd(c *api.Client, args []string) error {
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("sub add", flag.ContinueOnError)
		name := fs.String("name", "", "name")
		ua := fs.String("user-agent", "", "User-Agent to send")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: panjereh sub add <url> [--name N]")
		}
		var r api.ImportResult
		if err := c.Do("POST", "/api/subs", api.SubRequest{URL: fs.Arg(0), Name: *name, UserAgent: *ua}, &r); err != nil {
			return err
		}
		fmt.Printf("subscription added: %d servers\n", r.Added)
		return nil
	case "list", "ls":
		var subs []*api.Subscription
		if err := c.Do("GET", "/api/subs", nil, &subs); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tUSED / TOTAL\tEXPIRES\tUPDATED\tERROR")
		for _, s := range subs {
			usage, exp, upd := "", "", ""
			if s.Total > 0 {
				usage = human(s.Upload+s.Download) + " / " + human(s.Total)
			}
			if s.Expire > 0 {
				exp = time.Unix(s.Expire, 0).Format("2006-01-02")
			}
			if !s.Updated.IsZero() {
				upd = s.Updated.Local().Format("01-02 15:04")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", s.ID, s.Name, usage, exp, upd, s.Error)
		}
		return tw.Flush()
	case "update", "up":
		id := "all"
		if len(args) > 1 {
			id = args[1]
		}
		var r api.ImportResult
		if err := c.Do("POST", "/api/subs/"+id+"/update", nil, &r); err != nil {
			return err
		}
		for _, e := range r.Errors {
			fmt.Println("error:", e)
		}
		fmt.Println("updated")
		return nil
	case "rm", "remove", "delete":
		if len(args) != 2 {
			return errors.New("usage: panjereh sub rm <id>")
		}
		return c.Do("DELETE", "/api/subs/"+args[1], nil, nil)
	}
	return fmt.Errorf("unknown sub command %q", args[0])
}

func onOff(v string) (bool, error) {
	switch strings.ToLower(v) {
	case "on", "yes", "true", "1":
		return true, nil
	case "off", "no", "false", "0":
		return false, nil
	}
	return false, fmt.Errorf("%q: use on or off", v)
}

func set(c *api.Client, key, val string) error {
	var s api.Settings
	if err := c.Do("GET", "/api/settings", nil, &s); err != nil {
		return err
	}
	var err error
	num := func() int {
		n, e := strconv.Atoi(val)
		if e != nil {
			err = fmt.Errorf("%q is not a number", val)
		}
		return n
	}
	list := func() []string {
		var out []string
		for _, x := range strings.Split(val, ",") {
			if x = strings.TrimSpace(x); x != "" && x != "-" {
				out = append(out, x)
			}
		}
		return out
	}
	switch key {
	case "mode":
		if val != profile.ModeTUN && val != profile.ModeProxy {
			return errors.New("mode is tun or proxy")
		}
		s.Mode = val
	case "killswitch", "kill-switch":
		s.KillSwitch, err = onOff(val)
	case "lan", "allow-lan":
		s.AllowLAN, err = onOff(val)
	case "proxy-port":
		s.ProxyPort = num()
	case "share", "proxy-share":
		s.ProxyShare, err = onOff(val)
	case "dns", "remote-dns":
		s.RemoteDNS = val
	case "dns-strategy":
		s.DNSStrategy = val
	case "bypass-iran":
		s.BypassIran, err = onOff(val)
	case "bypass-domains":
		s.BypassDomains = list()
	case "bypass-ips":
		s.BypassIPs = list()
	case "autoconnect", "auto-connect":
		s.AutoConnect, err = onOff(val)
	case "mtu":
		s.MTU = num()
	case "log-level":
		s.LogLevel = val
	case "ui-port":
		s.UIPort = num()
	default:
		return fmt.Errorf("unknown setting %q (see panjereh help)", key)
	}
	if err != nil {
		return err
	}
	if err := c.Do("PUT", "/api/settings", s, &s); err != nil {
		return err
	}
	fmt.Println("saved")
	return nil
}

func printSettings(s api.Settings) {
	b := func(v bool) string {
		if v {
			return "on"
		}
		return "off"
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "mode\t%s\n", s.Mode)
	fmt.Fprintf(tw, "killswitch\t%s\n", b(s.KillSwitch))
	fmt.Fprintf(tw, "lan\t%s\n", b(s.AllowLAN))
	fmt.Fprintf(tw, "proxy-port\t%d\n", s.ProxyPort)
	fmt.Fprintf(tw, "share\t%s\n", b(s.ProxyShare))
	fmt.Fprintf(tw, "dns\t%s\n", s.RemoteDNS)
	fmt.Fprintf(tw, "dns-strategy\t%s\n", s.DNSStrategy)
	fmt.Fprintf(tw, "bypass-iran\t%s\n", b(s.BypassIran))
	fmt.Fprintf(tw, "bypass-domains\t%s\n", strings.Join(s.BypassDomains, ","))
	fmt.Fprintf(tw, "bypass-ips\t%s\n", strings.Join(s.BypassIPs, ","))
	fmt.Fprintf(tw, "split\t%s %s\n", s.SplitMode, strings.Join(s.SplitApps, ","))
	fmt.Fprintf(tw, "autoconnect\t%s\n", b(s.AutoConnect))
	fmt.Fprintf(tw, "mtu\t%d\n", s.MTU)
	fmt.Fprintf(tw, "log-level\t%s\n", s.LogLevel)
	fmt.Fprintf(tw, "ui-port\t%d\n", s.UIPort)
	tw.Flush()
}

func split(c *api.Client, args []string) error {
	var s api.Settings
	if err := c.Do("GET", "/api/settings", nil, &s); err != nil {
		return err
	}
	if len(args) == 0 || args[0] == "list" {
		fmt.Printf("mode: %s\n", s.SplitMode)
		for _, a := range s.SplitApps {
			fmt.Println("  " + a)
		}
		return nil
	}
	switch args[0] {
	case profile.SplitOff, profile.SplitBypass, profile.SplitOnly:
		s.SplitMode = args[0]
	case "add":
		have := map[string]bool{}
		for _, a := range s.SplitApps {
			have[a] = true
		}
		for _, a := range args[1:] {
			if !have[a] {
				s.SplitApps = append(s.SplitApps, a)
				have[a] = true
			}
		}
	case "rm", "remove":
		drop := map[string]bool{}
		for _, a := range args[1:] {
			drop[a] = true
		}
		var keep []string
		for _, a := range s.SplitApps {
			if !drop[a] {
				keep = append(keep, a)
			}
		}
		s.SplitApps = keep
	case "apps":
		var a api.Apps
		if err := c.Do("GET", "/api/apps", nil, &a); err != nil {
			return err
		}
		fmt.Println("Installed apps (name -> process):")
		for _, x := range a.Desktop {
			fmt.Printf("  %-32s %s\n", x.Name, x.Process)
		}
		fmt.Println("Running programs:")
		fmt.Println("  " + strings.Join(a.Running, " "))
		return nil
	default:
		return fmt.Errorf("unknown split command %q", args[0])
	}
	if err := c.Do("PUT", "/api/settings", s, &s); err != nil {
		return err
	}
	fmt.Printf("split: %s %s\n", s.SplitMode, strings.Join(s.SplitApps, ", "))
	return nil
}

func logs(c *api.Client, args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	follow := fs.Bool("f", false, "follow")
	n := fs.Int("n", 200, "lines")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var l api.Logs
	if err := c.Do("GET", "/api/logs?n="+strconv.Itoa(*n), nil, &l); err != nil {
		return err
	}
	for _, line := range l.Lines {
		fmt.Println(line)
	}
	for *follow {
		time.Sleep(time.Second)
		var nl api.Logs
		if err := c.Do("GET", "/api/logs?n=2000", nil, &nl); err != nil {
			return err
		}
		fresh := int(nl.Seq - l.Seq)
		if fresh > len(nl.Lines) {
			fresh = len(nl.Lines)
		}
		for _, line := range nl.Lines[len(nl.Lines)-fresh:] {
			fmt.Println(line)
		}
		l = nl
	}
	return nil
}

// gui opens the web UI, in an app-style window when a Chromium-family
// browser is installed.
func gui(c *api.Client) error {
	var code api.UICode
	if err := c.Do("POST", "/api/ui-code", nil, &code); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		fmt.Println("Open this link in your browser (run panjereh gui without sudo to open it directly):")
		fmt.Println(code.URL)
		return nil
	}
	for _, b := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser", "microsoft-edge", "vivaldi"} {
		if path, err := exec.LookPath(b); err == nil {
			cmd := exec.Command(path, "--app="+code.URL, "--class=panjereh", "--window-size=1100,760")
			if cmd.Start() == nil {
				return nil
			}
		}
	}
	if path, err := exec.LookPath("xdg-open"); err == nil {
		if exec.Command(path, code.URL).Start() == nil {
			return nil
		}
	}
	fmt.Println("Open this link in your browser:")
	fmt.Println(code.URL)
	return nil
}
