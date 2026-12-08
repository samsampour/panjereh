// Package profile holds the data model: connection profiles, subscriptions
// and the settings the daemon keeps on disk.
package profile

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"
)

// Kind names the protocol family of a profile.
type Kind string

const (
	KindSSH         Kind = "ssh"
	KindVLESS       Kind = "vless"
	KindVMess       Kind = "vmess"
	KindTrojan      Kind = "trojan"
	KindShadowsocks Kind = "shadowsocks"
	KindHysteria2   Kind = "hysteria2"
	KindTUIC        Kind = "tuic"
	KindAnyTLS      Kind = "anytls"
	KindSOCKS       Kind = "socks"
	KindHTTP        Kind = "http"
	KindWireGuard   Kind = "wireguard"
	// KindRaw is a sing-box outbound or endpoint pasted as JSON.
	KindRaw Kind = "singbox"
)

// Profile is one server the user can connect to.
type Profile struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Kind      Kind            `json:"kind"`
	Group     string          `json:"group,omitempty"` // subscription id, empty when added by hand
	SSH       *SSH            `json:"ssh,omitempty"`
	Proxy     *Proxy          `json:"proxy,omitempty"`
	WireGuard *WireGuard      `json:"wireguard,omitempty"`
	Raw       json.RawMessage `json:"raw,omitempty"`
	Added     time.Time       `json:"added"`
	// PingMS is the last TCP latency test: 0 untested, -1 failed.
	PingMS int `json:"ping_ms,omitempty"`
}

// SSH is an SSH tunnel account with the injector options NetMod-style
// clients offer: an HTTP payload, TLS with a chosen SNI, a remote proxy,
// UDPGW for UDP and DNSTT (SlowDNS).
type SSH struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	User       string `json:"user"`
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"` // PEM text

	// TLS wraps the connection in TLS first (stunnel / "SSL" mode).
	TLS bool   `json:"tls,omitempty"`
	SNI string `json:"sni,omitempty"`
	// Payload is sent before the SSH handshake (HTTP injection, WebSocket
	// upgrade ...). See package payload for the placeholders.
	Payload string `json:"payload,omitempty"`
	// ProxyHost/ProxyPort make the first hop a remote HTTP proxy; the
	// payload is then sent to the proxy.
	ProxyHost string `json:"proxy_host,omitempty"`
	ProxyPort int    `json:"proxy_port,omitempty"`

	// UDPGW is the port of badvpn-udpgw on the server (often 7300);
	// 0 means UDP is not carried (DNS still works over TCP).
	UDPGW int `json:"udpgw,omitempty"`

	DNSTT *DNSTT `json:"dnstt,omitempty"`

	// HostKey is the pinned SHA256 fingerprint of the server key. It is
	// filled in on the first successful connection (trust on first use).
	HostKey string `json:"host_key,omitempty"`
	// SkipHostKey accepts any server key.
	SkipHostKey bool `json:"skip_host_key,omitempty"`
	// Connections is how many parallel SSH connections to keep (1-4).
	Connections int `json:"connections,omitempty"`
}

// DNSTT tunnels the SSH connection through DNS with dnstt-client.
type DNSTT struct {
	// Resolver is "udp:8.8.8.8:53", "dot:dns.google:853" or
	// "doh:https://dns.google/dns-query".
	Resolver string `json:"resolver"`
	PubKey   string `json:"pubkey"`
	Domain   string `json:"domain"`
}

// Proxy is a single-hop proxy server described by a share link:
// VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS, SOCKS, HTTP.
type Proxy struct {
	Server   string `json:"server"`
	Port     int    `json:"port"`
	Ports    string `json:"ports,omitempty"` // port hopping range "20000-30000"
	UUID     string `json:"uuid,omitempty"`
	Password string `json:"password,omitempty"`
	Username string `json:"username,omitempty"`
	// Method is the Shadowsocks cipher or the VMess security.
	Method     string `json:"method,omitempty"`
	AlterID    int    `json:"alter_id,omitempty"`
	Flow       string `json:"flow,omitempty"`
	Encryption string `json:"encryption,omitempty"` // VLESS encryption, "none" normally

	// Transport: tcp ws grpc http(h2) httpupgrade xhttp quic kcp
	Network     string          `json:"network,omitempty"`
	Path        string          `json:"path,omitempty"`
	Host        string          `json:"host,omitempty"`
	ServiceName string          `json:"service_name,omitempty"`
	HeaderType  string          `json:"header_type,omitempty"`
	Mode        string          `json:"mode,omitempty"` // xhttp / grpc mode
	Seed        string          `json:"seed,omitempty"` // kcp seed
	Extra       json.RawMessage `json:"extra,omitempty"`

	// Security: none, tls, reality
	Security    string   `json:"security,omitempty"`
	SNI         string   `json:"sni,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Insecure    bool     `json:"insecure,omitempty"`
	PublicKey   string   `json:"public_key,omitempty"`
	ShortID     string   `json:"short_id,omitempty"`
	SpiderX     string   `json:"spider_x,omitempty"`
	PinSHA256   string   `json:"pin_sha256,omitempty"`

	// Hysteria2 / TUIC
	Obfs              string `json:"obfs,omitempty"`
	ObfsPassword      string `json:"obfs_password,omitempty"`
	UpMbps            int    `json:"up_mbps,omitempty"`
	DownMbps          int    `json:"down_mbps,omitempty"`
	CongestionControl string `json:"congestion_control,omitempty"`
	UDPRelayMode      string `json:"udp_relay_mode,omitempty"`

	// Shadowsocks SIP003 plugin
	Plugin     string `json:"plugin,omitempty"`
	PluginOpts string `json:"plugin_opts,omitempty"`
}

// WireGuard is a WireGuard peer configuration (wg-quick .conf or link).
type WireGuard struct {
	PrivateKey   string   `json:"private_key"`
	Address      []string `json:"address"`
	PublicKey    string   `json:"public_key"`
	PreSharedKey string   `json:"pre_shared_key,omitempty"`
	Server       string   `json:"server"`
	Port         int      `json:"port"`
	AllowedIPs   []string `json:"allowed_ips,omitempty"`
	Reserved     []int    `json:"reserved,omitempty"`
	MTU          int      `json:"mtu,omitempty"`
	Keepalive    int      `json:"keepalive,omitempty"`
}

// Subscription is a URL that returns a list of share links.
type Subscription struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	UserAgent string    `json:"user_agent,omitempty"`
	Updated   time.Time `json:"updated,omitempty"`
	Error     string    `json:"error,omitempty"`
	// From the subscription-userinfo header, in bytes and unix seconds.
	Upload   int64 `json:"upload,omitempty"`
	Download int64 `json:"download,omitempty"`
	Total    int64 `json:"total,omitempty"`
	Expire   int64 `json:"expire,omitempty"`
	// IntervalHours is how often the daemon refreshes it, 0 = never.
	IntervalHours int `json:"interval_hours,omitempty"`
}

// Endpoint returns the address the client connects to first, for display
// and latency tests.
func (p *Profile) Endpoint() (host string, port int) {
	switch {
	case p.SSH != nil:
		if p.SSH.ProxyHost != "" {
			return p.SSH.ProxyHost, p.SSH.ProxyPort
		}
		return p.SSH.Host, p.SSH.Port
	case p.Proxy != nil:
		return p.Proxy.Server, p.Proxy.Port
	case p.WireGuard != nil:
		return p.WireGuard.Server, p.WireGuard.Port
	case len(p.Raw) > 0:
		var r struct {
			Server string `json:"server"`
			Port   int    `json:"server_port"`
			Peers  []struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
			} `json:"peers"`
		}
		if json.Unmarshal(p.Raw, &r) == nil {
			if r.Server == "" && len(r.Peers) > 0 {
				return r.Peers[0].Address, r.Peers[0].Port
			}
			return r.Server, r.Port
		}
	}
	return "", 0
}

// Address is Endpoint joined as host:port.
func (p *Profile) Address() string {
	h, port := p.Endpoint()
	if h == "" {
		return ""
	}
	return JoinHostPort(h, port)
}

// JoinHostPort is net.JoinHostPort with an int port.
func JoinHostPort(host string, port int) string {
	if len(host) > 0 && host[0] != '[' && containsColon(host) {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

func containsColon(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == ':' {
			return true
		}
	}
	return false
}

// NewID returns a short random identifier.
func NewID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
