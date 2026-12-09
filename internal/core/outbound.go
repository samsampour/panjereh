package core

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/samsampour/panjereh/internal/profile"
)

type obj = map[string]any

// NeedsXray reports whether sing-box cannot speak this profile's
// transport, so the Xray helper has to carry it.
func NeedsXray(p *profile.Profile) bool {
	px := p.Proxy
	if px == nil {
		return false
	}
	switch p.Kind {
	case profile.KindVLESS, profile.KindVMess, profile.KindTrojan:
	default:
		return false
	}
	switch px.Network {
	case "xhttp", "kcp":
		return true
	case "tcp":
		if px.HeaderType == "http" {
			return true
		}
	}
	return p.Kind == profile.KindVLESS && px.Encryption != "" && px.Encryption != "none"
}

// outbound converts a profile to a sing-box outbound (or endpoint when
// endpoint is true), tagged "proxy". SSH profiles are not handled here:
// they reach sing-box as a local SOCKS outbound.
func outbound(p *profile.Profile) (o obj, endpoint bool, err error) {
	switch {
	case len(p.Raw) > 0:
		if err := json.Unmarshal(p.Raw, &o); err != nil {
			return nil, false, fmt.Errorf("stored sing-box JSON: %w", err)
		}
		o["tag"] = "proxy"
		_, peers := o["peers"]
		return o, o["type"] == "wireguard" && peers, nil
	case p.WireGuard != nil:
		return wireguard(p.WireGuard), true, nil
	case p.Proxy != nil:
		o, err := proxyOutbound(p.Kind, p.Proxy)
		return o, false, err
	}
	return nil, false, fmt.Errorf("profile %q has nothing to connect to", p.Name)
}

func proxyOutbound(kind profile.Kind, px *profile.Proxy) (obj, error) {
	o := obj{"tag": "proxy", "server": px.Server, "server_port": px.Port}
	switch kind {
	case profile.KindVLESS:
		o["type"] = "vless"
		o["uuid"] = px.UUID
		if px.Flow != "" {
			o["flow"] = px.Flow
		}
		o["packet_encoding"] = "xudp"
		setTLS(o, px)
		setTransport(o, px)
	case profile.KindVMess:
		o["type"] = "vmess"
		o["uuid"] = px.UUID
		sec := px.Method
		if sec == "" {
			sec = "auto"
		}
		o["security"] = sec
		if px.AlterID > 0 {
			o["alter_id"] = px.AlterID
		}
		setTLS(o, px)
		setTransport(o, px)
	case profile.KindTrojan:
		o["type"] = "trojan"
		o["password"] = px.Password
		setTLS(o, px)
		setTransport(o, px)
	case profile.KindShadowsocks:
		o["type"] = "shadowsocks"
		m := px.Method
		if m == "chacha20-poly1305" {
			m = "chacha20-ietf-poly1305"
		}
		o["method"] = m
		o["password"] = px.Password
		if px.Plugin != "" {
			switch px.Plugin {
			case "obfs-local", "v2ray-plugin":
				o["plugin"] = px.Plugin
				o["plugin_opts"] = px.PluginOpts
			default:
				return nil, fmt.Errorf("shadowsocks plugin %q is not supported (only obfs-local and v2ray-plugin)", px.Plugin)
			}
		}
	case profile.KindHysteria2:
		o["type"] = "hysteria2"
		o["password"] = px.Password
		if ports := hopPorts(px.Ports); len(ports) > 0 {
			o["server_ports"] = ports
		}
		if px.Obfs != "" {
			o["obfs"] = obj{"type": px.Obfs, "password": px.ObfsPassword}
		}
		if px.UpMbps > 0 {
			o["up_mbps"] = px.UpMbps
		}
		if px.DownMbps > 0 {
			o["down_mbps"] = px.DownMbps
		}
		o["tls"] = quicTLS(px, nil)
	case profile.KindTUIC:
		o["type"] = "tuic"
		o["uuid"] = px.UUID
		o["password"] = px.Password
		if px.CongestionControl != "" {
			o["congestion_control"] = px.CongestionControl
		}
		if px.UDPRelayMode != "" {
			o["udp_relay_mode"] = px.UDPRelayMode
		}
		o["tls"] = quicTLS(px, []string{"h3"})
	case profile.KindAnyTLS:
		o["type"] = "anytls"
		o["password"] = px.Password
		c := *px
		if c.Security == "" {
			c.Security = "tls"
		}
		setTLS(o, &c)
	case profile.KindSOCKS:
		o["type"] = "socks"
		o["version"] = "5"
		if px.Username != "" {
			o["username"], o["password"] = px.Username, px.Password
		}
	case profile.KindHTTP:
		o["type"] = "http"
		if px.Username != "" {
			o["username"], o["password"] = px.Username, px.Password
		}
		setTLS(o, px)
	default:
		return nil, fmt.Errorf("unsupported profile kind %q", kind)
	}
	return o, nil
}

func serverName(px *profile.Proxy) string {
	if px.SNI != "" {
		return px.SNI
	}
	if px.Host != "" && !strings.Contains(px.Host, ",") && net.ParseIP(px.Host) == nil {
		return px.Host
	}
	if net.ParseIP(px.Server) == nil {
		return px.Server
	}
	return ""
}

var utlsNames = map[string]bool{
	"chrome": true, "firefox": true, "edge": true, "safari": true, "360": true,
	"qq": true, "ios": true, "android": true, "random": true, "randomized": true,
}

func setTLS(o obj, px *profile.Proxy) {
	if px.Security != "tls" && px.Security != "reality" {
		return
	}
	t := obj{"enabled": true}
	if sn := serverName(px); sn != "" {
		t["server_name"] = sn
	}
	if px.Insecure {
		t["insecure"] = true
	}
	if len(px.ALPN) > 0 {
		t["alpn"] = px.ALPN
	}
	fp := strings.ToLower(px.Fingerprint)
	if fp != "" && fp != "none" && !utlsNames[fp] {
		fp = "chrome"
	}
	if px.Security == "reality" {
		if fp == "" || fp == "none" {
			fp = "chrome"
		}
		t["reality"] = obj{"enabled": true, "public_key": px.PublicKey, "short_id": px.ShortID}
	}
	if fp != "" && fp != "none" {
		t["utls"] = obj{"enabled": true, "fingerprint": fp}
	}
	o["tls"] = t
}

func quicTLS(px *profile.Proxy, alpn []string) obj {
	t := obj{"enabled": true}
	if sn := serverName(px); sn != "" {
		t["server_name"] = sn
	}
	if px.Insecure {
		t["insecure"] = true
	}
	if len(px.ALPN) > 0 {
		alpn = px.ALPN
	}
	if len(alpn) > 0 {
		t["alpn"] = alpn
	}
	return t
}

func setTransport(o obj, px *profile.Proxy) {
	switch px.Network {
	case "ws":
		path, ed := splitEarlyData(px.Path)
		t := obj{"type": "ws", "path": orSlash(path)}
		if px.Host != "" {
			t["headers"] = obj{"Host": px.Host}
		}
		if ed > 0 {
			t["max_early_data"] = ed
			t["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		o["transport"] = t
	case "grpc":
		o["transport"] = obj{"type": "grpc", "service_name": px.ServiceName}
	case "http":
		t := obj{"type": "http", "path": orSlash(px.Path)}
		if px.Host != "" {
			t["host"] = splitComma(px.Host)
		}
		o["transport"] = t
	case "httpupgrade":
		t := obj{"type": "httpupgrade", "path": orSlash(px.Path)}
		if px.Host != "" {
			t["host"] = px.Host
		}
		o["transport"] = t
	case "quic":
		o["transport"] = obj{"type": "quic"}
	}
}

// splitEarlyData turns "/path?ed=2048" into ("/path", 2048).
func splitEarlyData(path string) (string, int) {
	base, q, ok := strings.Cut(path, "?")
	if !ok {
		return path, 0
	}
	var rest []string
	ed := 0
	for _, kv := range strings.Split(q, "&") {
		if v, ok := strings.CutPrefix(kv, "ed="); ok {
			ed, _ = strconv.Atoi(v)
			continue
		}
		if kv != "" {
			rest = append(rest, kv)
		}
	}
	if len(rest) > 0 {
		base += "?" + strings.Join(rest, "&")
	}
	return base, ed
}

func orSlash(p string) string {
	if p == "" {
		return "/"
	}
	return p
}

func splitComma(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// hopPorts turns "443,20000-30000" into sing-box ranges.
func hopPorts(s string) []string {
	var out []string
	for _, part := range splitComma(s) {
		a, b, ok := strings.Cut(part, "-")
		if !ok {
			b = a
		}
		if _, err := strconv.Atoi(a); err != nil {
			continue
		}
		if _, err := strconv.Atoi(b); err != nil {
			continue
		}
		out = append(out, a+":"+b)
	}
	return out
}

func wireguard(w *profile.WireGuard) obj {
	peer := obj{
		"address":     w.Server,
		"port":        w.Port,
		"public_key":  w.PublicKey,
		"allowed_ips": []string{"0.0.0.0/0", "::/0"},
	}
	if w.PreSharedKey != "" {
		peer["pre_shared_key"] = w.PreSharedKey
	}
	if w.Keepalive > 0 {
		peer["persistent_keepalive_interval"] = w.Keepalive
	}
	if len(w.Reserved) == 3 {
		peer["reserved"] = w.Reserved
	}
	o := obj{
		"type":        "wireguard",
		"tag":         "proxy",
		"address":     w.Address,
		"private_key": w.PrivateKey,
		"peers":       []obj{peer},
	}
	if w.MTU > 0 {
		o["mtu"] = w.MTU
	}
	return o
}
