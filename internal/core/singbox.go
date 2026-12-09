// Package core builds configurations for the sing-box and Xray cores and
// runs them as child processes.
package core

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/samsampour/panjereh/internal/profile"
)

// Upstream says how sing-box reaches the server. When SocksPort is set the
// server is behind a local SOCKS5 proxy (the SSH engine or the Xray
// helper); otherwise sing-box speaks the profile's protocol itself.
type Upstream struct {
	SocksPort int
	SocksUDP  bool
}

// Options are the per-connection choices for the sing-box config.
type Options struct {
	Settings profile.Settings
	// Mark is the routing mark of sing-box's own sockets (TUN mode).
	Mark int
	// DirectDNS is the network's own resolver (TUN mode); empty uses the
	// system resolver.
	DirectDNS string
	// HelperPaths are programs whose traffic must go out directly
	// (dnstt-client, which reaches its resolver over plain DNS).
	HelperPaths []string
	// ClashAPI is "127.0.0.1:port" for traffic statistics, with Secret.
	ClashAPI string
	Secret   string
}

// TunAddress is the address of the TUN device.
var TunAddress = []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"}

// BuildSingBox returns the sing-box JSON config for profile p.
func BuildSingBox(p *profile.Profile, up Upstream, o Options) ([]byte, error) {
	s := o.Settings
	s.Normalize()
	tun := s.Mode == profile.ModeTUN

	var proxy obj
	endpoint := false
	udp := true
	if up.SocksPort > 0 {
		proxy = obj{
			"type": "socks", "tag": "proxy", "version": "5",
			"server": "127.0.0.1", "server_port": up.SocksPort,
			// The helper listens on loopback; without this the TUN's
			// interface binding would send it out the network card.
			"bind_interface": "lo",
		}
		if !up.SocksUDP {
			proxy["network"] = "tcp"
			udp = false
		}
	} else {
		var err error
		proxy, endpoint, err = outbound(p)
		if err != nil {
			return nil, err
		}
	}

	cfg := obj{
		"log": obj{"level": s.LogLevel, "timestamp": true},
	}

	listen := "127.0.0.1"
	if s.ProxyShare {
		listen = "::"
	}
	inbounds := []obj{{
		"type": "mixed", "tag": "mixed-in", "listen": listen, "listen_port": s.ProxyPort,
	}}
	if tun {
		t := obj{
			"type":           "tun",
			"tag":            "tun-in",
			"interface_name": s.TunName,
			"address":        TunAddress,
			"auto_route":     true,
			"strict_route":   true,
		}
		if s.MTU > 0 {
			t["mtu"] = s.MTU
		}
		inbounds = append([]obj{t}, inbounds...)
	}
	cfg["inbounds"] = inbounds

	direct := obj{"type": "direct", "tag": "direct"}
	if endpoint {
		cfg["endpoints"] = []obj{proxy}
		cfg["outbounds"] = []obj{direct}
	} else {
		cfg["outbounds"] = []obj{proxy, direct}
	}

	dns, err := dnsConfig(s, o, tun)
	if err != nil {
		return nil, err
	}
	cfg["dns"] = dns

	route := obj{
		"rules":                   routeRules(s, o, tun, udp),
		"final":                   "proxy",
		"default_domain_resolver": "dns-direct",
	}
	if s.SplitMode == profile.SplitOnly {
		route["final"] = "direct"
	}
	if tun {
		route["auto_detect_interface"] = true
		if o.Mark != 0 {
			route["default_mark"] = o.Mark
		}
	}
	cfg["route"] = route

	if o.ClashAPI != "" {
		cfg["experimental"] = obj{"clash_api": obj{"external_controller": o.ClashAPI, "secret": o.Secret}}
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func dnsConfig(s profile.Settings, o Options, tun bool) (obj, error) {
	remote, err := dnsServer(s.RemoteDNS)
	if err != nil {
		return nil, err
	}
	remote["tag"] = "dns-remote"
	remote["detour"] = "proxy"

	var direct obj
	if tun && o.DirectDNS != "" {
		direct = obj{"type": "udp", "tag": "dns-direct", "server": o.DirectDNS}
	} else {
		direct = obj{"type": "local", "tag": "dns-direct"}
	}

	var rules []obj
	if d := bypassDomains(s); len(d) > 0 {
		rules = append(rules, obj{"domain_suffix": d, "server": "dns-direct"})
	}
	if s.SplitMode == profile.SplitOnly && len(s.SplitApps) == 0 {
		// nothing is tunnelled; keep DNS local too
		rules = append(rules, obj{"action": "route", "server": "dns-direct"})
	}
	dns := obj{
		"servers":  []obj{remote, direct},
		"final":    "dns-remote",
		"strategy": s.DNSStrategy,
	}
	if len(rules) > 0 {
		dns["rules"] = rules
	}
	return dns, nil
}

// dnsServer reads "1.1.1.1", "tcp://1.1.1.1", "tls://dns.google",
// "https://cloudflare-dns.com/dns-query" or "udp://8.8.8.8".
func dnsServer(spec string) (obj, error) {
	spec = strings.TrimSpace(spec)
	if !strings.Contains(spec, "://") {
		return obj{"type": "tcp", "server": spec}, nil
	}
	u, err := url.Parse(spec)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("remote DNS %q is not valid", spec)
	}
	d := obj{"server": u.Hostname()}
	if u.Port() != "" {
		var port int
		fmt.Sscan(u.Port(), &port)
		d["server_port"] = port
	}
	switch u.Scheme {
	case "tcp", "udp", "tls", "https", "quic":
		d["type"] = u.Scheme
	case "h3":
		d["type"] = "h3"
	default:
		return nil, fmt.Errorf("remote DNS scheme %q is not supported", u.Scheme)
	}
	if (u.Scheme == "https" || u.Scheme == "h3") && u.Path != "" && u.Path != "/dns-query" {
		d["path"] = u.Path
	}
	if u.Scheme != "tcp" && u.Scheme != "udp" && u.Scheme != "quic" {
		d["domain_resolver"] = "dns-direct"
	}
	return d, nil
}

func bypassDomains(s profile.Settings) []string {
	var d []string
	if s.BypassIran {
		d = append(d, "ir")
	}
	for _, x := range s.BypassDomains {
		if x = strings.Trim(strings.TrimSpace(x), "."); x != "" {
			d = append(d, x)
		}
	}
	return d
}

// appMatch splits app entries into process names and full paths.
func appMatch(apps []string) obj {
	var names, paths []string
	for _, a := range apps {
		a = strings.TrimSpace(a)
		switch {
		case a == "":
		case strings.HasPrefix(a, "/"):
			paths = append(paths, a)
		default:
			names = append(names, a)
		}
	}
	m := obj{}
	if len(names) > 0 {
		m["process_name"] = names
	}
	if len(paths) > 0 {
		m["process_path"] = paths
	}
	return m
}

func with(m obj, kv ...any) obj {
	out := obj{}
	for k, v := range m {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

func routeRules(s profile.Settings, o Options, tun, udp bool) []obj {
	var rules []obj
	if tun && len(o.HelperPaths) > 0 {
		rules = append(rules, obj{"process_path": o.HelperPaths, "outbound": "direct"})
	}
	rules = append(rules,
		obj{"action": "sniff"},
		obj{"protocol": "dns", "action": "hijack-dns"},
		obj{"ip_is_private": true, "outbound": "direct"},
	)
	if d := bypassDomains(s); len(d) > 0 {
		rules = append(rules, obj{"domain_suffix": d, "outbound": "direct"})
	}
	if len(s.BypassIPs) > 0 {
		rules = append(rules, obj{"ip_cidr": s.BypassIPs, "outbound": "direct"})
	}
	apps := appMatch(s.SplitApps)
	switch {
	case s.SplitMode == profile.SplitBypass && len(apps) > 0:
		rules = append(rules, with(apps, "outbound", "direct"))
	case s.SplitMode == profile.SplitOnly:
		if len(apps) > 0 {
			if !udp {
				rules = append(rules, with(apps, "network", "udp", "action", "reject"))
			}
			rules = append(rules, with(apps, "outbound", "proxy"))
		}
		return rules
	}
	if !udp {
		// Fail UDP at once so apps fall back to TCP (QUIC -> HTTPS).
		rules = append(rules, obj{"network": "udp", "action": "reject"})
	}
	return rules
}
