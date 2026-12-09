package profile

// Split tunnelling modes.
const (
	SplitOff    = "off"    // every app uses the tunnel
	SplitBypass = "bypass" // listed apps skip the tunnel
	SplitOnly   = "only"   // only listed apps use the tunnel
)

// Connection modes.
const (
	ModeTUN   = "tun"   // system-wide through a TUN device (needs root)
	ModeProxy = "proxy" // only a local SOCKS5/HTTP proxy
)

// Settings are the user's choices, kept by the daemon.
type Settings struct {
	Mode string `json:"mode"`

	// KillSwitch blocks all traffic outside the tunnel while connected,
	// and keeps blocking if the tunnel or the daemon dies.
	KillSwitch bool `json:"kill_switch"`
	// AllowLAN keeps the local network reachable under the kill switch.
	AllowLAN bool `json:"allow_lan"`

	// ProxyPort is the local SOCKS5+HTTP proxy port (both modes).
	ProxyPort int `json:"proxy_port"`
	// ProxyShare listens on all interfaces so other devices can use it.
	ProxyShare bool `json:"proxy_share"`

	// RemoteDNS is asked through the tunnel (TCP), e.g. 1.1.1.1.
	RemoteDNS string `json:"remote_dns"`
	// DNSStrategy: ipv4_only, prefer_ipv4, prefer_ipv6, ipv6_only.
	DNSStrategy string `json:"dns_strategy"`

	// BypassIran sends .ir sites directly, not through the tunnel.
	BypassIran    bool     `json:"bypass_iran"`
	BypassDomains []string `json:"bypass_domains,omitempty"`
	BypassIPs     []string `json:"bypass_ips,omitempty"`

	SplitMode string   `json:"split_mode"`
	SplitApps []string `json:"split_apps,omitempty"`

	AutoConnect bool   `json:"auto_connect"`
	LastProfile string `json:"last_profile,omitempty"`

	TunName  string `json:"tun_name"`
	MTU      int    `json:"mtu,omitempty"`
	LogLevel string `json:"log_level"`
	UIPort   int    `json:"ui_port"`
}

// DefaultSettings are used on first start and fill missing fields.
func DefaultSettings() Settings {
	return Settings{
		Mode:        ModeTUN,
		KillSwitch:  false,
		AllowLAN:    true,
		ProxyPort:   10808,
		RemoteDNS:   "1.1.1.1",
		DNSStrategy: "ipv4_only",
		SplitMode:   SplitOff,
		TunName:     "panjereh0",
		LogLevel:    "warn",
		UIPort:      9277,
	}
}

// Normalize fills zero values with defaults and fixes unknown choices.
func (s *Settings) Normalize() {
	d := DefaultSettings()
	if s.Mode != ModeTUN && s.Mode != ModeProxy {
		s.Mode = d.Mode
	}
	if s.ProxyPort <= 0 || s.ProxyPort > 65535 {
		s.ProxyPort = d.ProxyPort
	}
	if s.RemoteDNS == "" {
		s.RemoteDNS = d.RemoteDNS
	}
	switch s.DNSStrategy {
	case "ipv4_only", "prefer_ipv4", "prefer_ipv6", "ipv6_only":
	default:
		s.DNSStrategy = d.DNSStrategy
	}
	switch s.SplitMode {
	case SplitOff, SplitBypass, SplitOnly:
	default:
		s.SplitMode = SplitOff
	}
	if s.TunName == "" {
		s.TunName = d.TunName
	}
	switch s.LogLevel {
	case "trace", "debug", "info", "warn", "error":
	default:
		s.LogLevel = d.LogLevel
	}
	if s.UIPort <= 0 || s.UIPort > 65535 {
		s.UIPort = d.UIPort
	}
}
