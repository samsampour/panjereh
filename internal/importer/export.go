package importer

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/samsampour/panjereh/internal/profile"
)

// ToLink turns a profile back into a share link that this program (and,
// for the V2Ray family, other clients) can import.
func ToLink(p *profile.Profile) (string, error) {
	switch {
	case p.SSH != nil:
		return sshLink(p), nil
	case p.WireGuard != nil:
		w := p.WireGuard
		q := url.Values{}
		q.Set("publickey", w.PublicKey)
		if w.PreSharedKey != "" {
			q.Set("presharedkey", w.PreSharedKey)
		}
		q.Set("address", strings.Join(w.Address, ","))
		if len(w.Reserved) == 3 {
			q.Set("reserved", fmt.Sprintf("%d,%d,%d", w.Reserved[0], w.Reserved[1], w.Reserved[2]))
		}
		if w.MTU > 0 {
			q.Set("mtu", strconv.Itoa(w.MTU))
		}
		return "wireguard://" + url.PathEscape(w.PrivateKey) + "@" + profile.JoinHostPort(w.Server, w.Port) +
			"?" + q.Encode() + "#" + url.PathEscape(p.Name), nil
	case p.Proxy != nil:
		return proxyLink(p)
	case len(p.Raw) > 0:
		return string(p.Raw), nil
	}
	return "", fmt.Errorf("nothing to export")
}

func sshLink(p *profile.Profile) string {
	c := p.SSH
	q := url.Values{}
	if c.TLS {
		q.Set("tls", "1")
	}
	if c.SNI != "" {
		q.Set("sni", c.SNI)
	}
	if c.Payload != "" {
		q.Set("payload_b64", base64.RawURLEncoding.EncodeToString([]byte(c.Payload)))
	}
	if c.ProxyHost != "" {
		q.Set("proxy", profile.JoinHostPort(c.ProxyHost, c.ProxyPort))
	}
	if c.UDPGW > 0 {
		q.Set("udpgw", strconv.Itoa(c.UDPGW))
	}
	if c.Connections > 1 {
		q.Set("connections", strconv.Itoa(c.Connections))
	}
	if d := c.DNSTT; d != nil {
		q.Set("dnstt_domain", d.Domain)
		q.Set("dnstt_pubkey", d.PubKey)
		q.Set("dnstt_resolver", d.Resolver)
	}
	s := "ssh://" + url.PathEscape(c.User) + ":" + url.PathEscape(c.Password) + "@" + profile.JoinHostPort(c.Host, c.Port)
	if len(q) > 0 {
		s += "?" + q.Encode()
	}
	return s + "#" + url.PathEscape(p.Name)
}

func proxyLink(p *profile.Profile) (string, error) {
	px := p.Proxy
	hp := profile.JoinHostPort(px.Server, px.Port)
	name := "#" + url.PathEscape(p.Name)
	q := url.Values{}
	addStream := func() {
		if px.Network != "" && px.Network != "tcp" {
			q.Set("type", px.Network)
		} else {
			q.Set("type", "tcp")
		}
		setNonEmpty(q, "security", px.Security)
		setNonEmpty(q, "sni", px.SNI)
		setNonEmpty(q, "fp", px.Fingerprint)
		setNonEmpty(q, "alpn", strings.Join(px.ALPN, ","))
		setNonEmpty(q, "pbk", px.PublicKey)
		setNonEmpty(q, "sid", px.ShortID)
		setNonEmpty(q, "spx", px.SpiderX)
		setNonEmpty(q, "flow", px.Flow)
		setNonEmpty(q, "path", px.Path)
		setNonEmpty(q, "host", px.Host)
		setNonEmpty(q, "serviceName", px.ServiceName)
		setNonEmpty(q, "headerType", px.HeaderType)
		setNonEmpty(q, "mode", px.Mode)
		setNonEmpty(q, "seed", px.Seed)
		if len(px.Extra) > 0 {
			q.Set("extra", string(px.Extra))
		}
		if px.Insecure {
			q.Set("allowInsecure", "1")
		}
	}
	switch p.Kind {
	case profile.KindVLESS:
		addStream()
		enc := px.Encryption
		if enc == "" {
			enc = "none"
		}
		q.Set("encryption", enc)
		return "vless://" + url.PathEscape(px.UUID) + "@" + hp + "?" + q.Encode() + name, nil
	case profile.KindTrojan:
		addStream()
		return "trojan://" + url.PathEscape(px.Password) + "@" + hp + "?" + q.Encode() + name, nil
	case profile.KindVMess:
		v := map[string]any{
			"v": "2", "ps": p.Name, "add": px.Server, "port": strconv.Itoa(px.Port), "id": px.UUID,
			"aid": strconv.Itoa(px.AlterID), "scy": orDefault(px.Method, "auto"), "net": orDefault(px.Network, "tcp"),
			"type": orDefault(px.HeaderType, "none"), "host": px.Host, "path": px.Path, "tls": px.Security,
			"sni": px.SNI, "alpn": strings.Join(px.ALPN, ","), "fp": px.Fingerprint,
		}
		if px.Network == "grpc" {
			v["path"] = px.ServiceName
			v["type"] = orDefault(px.Mode, "gun")
		}
		b, _ := json.Marshal(v)
		return "vmess://" + base64.StdEncoding.EncodeToString(b), nil
	case profile.KindShadowsocks:
		ui := base64.RawURLEncoding.EncodeToString([]byte(px.Method + ":" + px.Password))
		s := "ss://" + ui + "@" + hp
		if px.Plugin != "" {
			s += "?plugin=" + url.QueryEscape(px.Plugin+";"+px.PluginOpts)
		}
		return s + name, nil
	case profile.KindHysteria2:
		setNonEmpty(q, "sni", px.SNI)
		setNonEmpty(q, "obfs", px.Obfs)
		setNonEmpty(q, "obfs-password", px.ObfsPassword)
		setNonEmpty(q, "mport", px.Ports)
		if px.Insecure {
			q.Set("insecure", "1")
		}
		return "hysteria2://" + url.PathEscape(px.Password) + "@" + hp + "/?" + q.Encode() + name, nil
	case profile.KindTUIC:
		setNonEmpty(q, "sni", px.SNI)
		setNonEmpty(q, "alpn", strings.Join(px.ALPN, ","))
		setNonEmpty(q, "congestion_control", px.CongestionControl)
		setNonEmpty(q, "udp_relay_mode", px.UDPRelayMode)
		if px.Insecure {
			q.Set("allow_insecure", "1")
		}
		return "tuic://" + url.PathEscape(px.UUID) + ":" + url.PathEscape(px.Password) + "@" + hp + "?" + q.Encode() + name, nil
	case profile.KindAnyTLS:
		setNonEmpty(q, "sni", px.SNI)
		if px.Insecure {
			q.Set("insecure", "1")
		}
		return "anytls://" + url.PathEscape(px.Password) + "@" + hp + "?" + q.Encode() + name, nil
	case profile.KindSOCKS:
		ui := ""
		if px.Username != "" {
			ui = base64.RawURLEncoding.EncodeToString([]byte(px.Username+":"+px.Password)) + "@"
		}
		return "socks://" + ui + hp + name, nil
	}
	return "", fmt.Errorf("no share link format for %s", p.Kind)
}

func setNonEmpty(q url.Values, k, v string) {
	if v != "" {
		q.Set(k, v)
	}
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
