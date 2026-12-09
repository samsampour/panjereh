package importer

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/samsampour/panjereh/internal/payload"
	"github.com/samsampour/panjereh/internal/profile"
)

// ParseLink turns one share link into a profile.
func ParseLink(s string) (*profile.Profile, error) {
	s = strings.TrimSpace(s)
	scheme, _, ok := strings.Cut(s, "://")
	if !ok {
		return nil, fmt.Errorf("not a link")
	}
	var (
		p   *profile.Profile
		err error
	)
	switch strings.ToLower(scheme) {
	case "vmess":
		p, err = parseVMess(s)
	case "vless":
		p, err = parseV2URL(s, profile.KindVLESS)
	case "trojan", "trojan-go":
		p, err = parseV2URL(s, profile.KindTrojan)
	case "ss":
		p, err = parseSS(s)
	case "hysteria2", "hy2":
		p, err = parseHy2(s)
	case "tuic":
		p, err = parseTUIC(s)
	case "anytls":
		p, err = parseAnyTLS(s)
	case "socks", "socks5":
		p, err = parseSocks(s)
	case "ssh":
		p, err = parseSSH(s)
	case "wireguard", "wg":
		p, err = parseWGLink(s)
	default:
		return nil, fmt.Errorf("unsupported link type %q", scheme)
	}
	if err != nil {
		return nil, fmt.Errorf("%s link: %w", strings.ToLower(scheme), err)
	}
	if p.Name == "" {
		p.Name = string(p.Kind) + " " + p.Address()
	}
	return p, nil
}

func normNetwork(n string) string {
	switch n = strings.ToLower(strings.TrimSpace(n)); n {
	case "", "raw", "tcp":
		return "tcp"
	case "h2", "http":
		return "http"
	case "splithttp":
		return "xhttp"
	case "mkcp":
		return "kcp"
	}
	return n
}

// parseV2URL reads the "standard" VLESS / Trojan / VMess URL form.
func parseV2URL(s string, kind profile.Kind) (*profile.Profile, error) {
	l, err := parseLinkURL(s)
	if err != nil {
		return nil, err
	}
	if l.port == 0 {
		l.port = 443
	}
	px := &profile.Proxy{Server: l.host, Port: l.port}
	switch kind {
	case profile.KindTrojan:
		px.Password = l.user
		if l.hasPass {
			px.Password = l.user + ":" + l.pass
		}
		if px.Password == "" {
			return nil, fmt.Errorf("missing password")
		}
	default:
		px.UUID = l.user
		if px.UUID == "" {
			return nil, fmt.Errorf("missing uuid")
		}
	}
	px.Network = normNetwork(l.q("type", "network", "net"))
	px.Security = strings.ToLower(l.q("security"))
	if px.Security == "" && kind == profile.KindTrojan {
		px.Security = "tls"
	}
	if px.Security == "none" {
		px.Security = ""
	}
	px.SNI = l.q("sni", "peer", "servername")
	px.Fingerprint = l.q("fp", "fingerprint")
	px.ALPN = splitList(l.q("alpn"))
	px.PublicKey = l.q("pbk", "publickey", "public_key")
	px.ShortID = l.q("sid", "shortid", "short_id")
	px.SpiderX = l.q("spx", "spiderx")
	px.Flow = l.q("flow")
	px.Encryption = l.q("encryption")
	if px.Encryption == "none" {
		px.Encryption = ""
	}
	px.Insecure = l.qBool("allowinsecure", "insecure", "allow_insecure", "skip-cert-verify")
	px.Host = l.q("host", "authority")
	px.Path = l.q("path")
	px.ServiceName = l.q("servicename", "service_name")
	px.HeaderType = strings.ToLower(l.q("headertype", "header_type"))
	px.Mode = l.q("mode")
	px.Seed = l.q("seed")
	px.Method = l.q("scy", "security_cipher")
	if kind == profile.KindVMess {
		px.Method = l.q("encryption", "scy")
		px.Encryption = ""
		px.AlterID = l.qInt("aid", "alterid")
	}
	if px.Network == "grpc" && px.ServiceName == "" {
		px.ServiceName = strings.TrimPrefix(px.Path, "/")
		px.Path = ""
	}
	if ex := l.q("extra"); ex != "" && json.Valid([]byte(ex)) {
		px.Extra = json.RawMessage(ex)
	}
	return &profile.Profile{Kind: kind, Name: l.fragment, Proxy: px}, nil
}

// flexString accepts a JSON string or number.
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*f = flexString(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*f = flexString(n.String())
	return nil
}

// parseVMess reads the v2rayN base64 JSON form, falling back to the URL form.
func parseVMess(s string) (*profile.Profile, error) {
	body := strings.TrimSpace(s[len("vmess://"):])
	name := ""
	if i := strings.IndexByte(body, '#'); i >= 0 {
		name = unescape(body[i+1:])
		body = body[:i]
	}
	raw, ok := decodeB64(body)
	if !ok || !json.Valid(raw) {
		return parseV2URL(s, profile.KindVMess)
	}
	var v struct {
		PS, Add, ID, Scy, Net, Type, Host, Path, TLS, SNI, ALPN, FP string
		Port, Aid                                                  flexString
		Insecure                                                   flexString `json:"allowInsecure"`
		Insecure2                                                  flexString `json:"insecure"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	port, _ := strconv.Atoi(string(v.Port))
	if v.Add == "" || port <= 0 || port > 65535 || v.ID == "" {
		return nil, fmt.Errorf("missing address, port or id")
	}
	aid, _ := strconv.Atoi(string(v.Aid))
	px := &profile.Proxy{
		Server: v.Add, Port: port, UUID: v.ID, AlterID: aid, Method: v.Scy,
		Network: normNetwork(v.Net), Host: v.Host, Path: v.Path, SNI: v.SNI,
		Fingerprint: v.FP, ALPN: splitList(v.ALPN),
		Insecure: truthy(string(v.Insecure)) || truthy(string(v.Insecure2)),
	}
	if t := strings.ToLower(v.TLS); t == "tls" || t == "reality" {
		px.Security = t
	}
	switch px.Network {
	case "tcp":
		px.HeaderType = strings.ToLower(v.Type)
	case "kcp":
		px.HeaderType = strings.ToLower(v.Type)
		px.Seed = v.Path
		px.Path = ""
	case "grpc":
		px.ServiceName = v.Path
		px.Mode = v.Type
		px.Path = ""
	case "xhttp":
		px.Mode = v.Type
	}
	if px.HeaderType == "none" {
		px.HeaderType = ""
	}
	if name == "" {
		name = v.PS
	}
	return &profile.Profile{Kind: profile.KindVMess, Name: name, Proxy: px}, nil
}

// parseSS reads SIP002 links and the older all-base64 form.
func parseSS(s string) (*profile.Profile, error) {
	body := s[len("ss://"):]
	name := ""
	if i := strings.IndexByte(body, '#'); i >= 0 {
		name = unescape(body[i+1:])
		body = body[:i]
	}
	query := ""
	if i := strings.IndexByte(body, '?'); i >= 0 {
		query = body[i+1:]
		body = body[:i]
	}
	body = strings.TrimSuffix(body, "/")
	if !strings.Contains(body, "@") {
		dec, ok := decodeB64(body)
		if !ok {
			return nil, fmt.Errorf("cannot decode")
		}
		body = string(dec)
	}
	at := strings.LastIndexByte(body, '@')
	if at < 0 {
		return nil, fmt.Errorf("missing server")
	}
	userinfo, hostport := body[:at], body[at+1:]
	var method, password string
	if dec, ok := decodeB64(userinfo); ok && strings.Contains(string(dec), ":") {
		method, password, _ = strings.Cut(string(dec), ":")
	} else {
		method, password, _ = strings.Cut(unescape(userinfo), ":")
	}
	host, portStr, err := splitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 || host == "" {
		return nil, fmt.Errorf("bad server %q", hostport)
	}
	if method == "" || password == "" {
		return nil, fmt.Errorf("missing method or password")
	}
	px := &profile.Proxy{Server: host, Port: port, Method: strings.ToLower(method), Password: password}
	q := parseQuery(query)
	if pl := q["plugin"]; pl != "" {
		name, opts, _ := strings.Cut(pl, ";")
		px.Plugin, px.PluginOpts = name, opts
		if px.Plugin == "simple-obfs" {
			px.Plugin = "obfs-local"
		}
	}
	return &profile.Profile{Kind: profile.KindShadowsocks, Name: name, Proxy: px}, nil
}

func parseHy2(s string) (*profile.Profile, error) {
	l, err := parseLinkURL(s)
	if err != nil {
		return nil, err
	}
	if l.port == 0 {
		l.port = 443
	}
	pw := l.user
	if l.hasPass {
		pw = l.user + ":" + l.pass
	}
	px := &profile.Proxy{
		Server: l.host, Port: l.port, Password: pw, Security: "tls",
		SNI: l.q("sni", "peer"), Insecure: l.qBool("insecure", "allowinsecure"),
		Obfs: l.q("obfs"), ObfsPassword: l.q("obfs-password", "obfs_password", "obfspassword"),
		PinSHA256: l.q("pinsha256"), ALPN: splitList(l.q("alpn")),
		UpMbps: l.qInt("upmbps", "up"), DownMbps: l.qInt("downmbps", "down"),
	}
	if strings.ContainsAny(l.portRaw, ",-") {
		px.Ports = l.portRaw
	} else if mp := l.q("mport", "ports"); mp != "" {
		px.Ports = mp
	}
	return &profile.Profile{Kind: profile.KindHysteria2, Name: l.fragment, Proxy: px}, nil
}

func parseTUIC(s string) (*profile.Profile, error) {
	l, err := parseLinkURL(s)
	if err != nil {
		return nil, err
	}
	if l.port == 0 {
		l.port = 443
	}
	if l.user == "" {
		return nil, fmt.Errorf("missing uuid")
	}
	px := &profile.Proxy{
		Server: l.host, Port: l.port, UUID: l.user, Password: l.pass, Security: "tls",
		SNI: l.q("sni"), ALPN: splitList(l.q("alpn")),
		Insecure:          l.qBool("allow_insecure", "allowinsecure", "insecure"),
		CongestionControl: l.q("congestion_control", "congestion"),
		UDPRelayMode:      l.q("udp_relay_mode"),
	}
	return &profile.Profile{Kind: profile.KindTUIC, Name: l.fragment, Proxy: px}, nil
}

func parseAnyTLS(s string) (*profile.Profile, error) {
	l, err := parseLinkURL(s)
	if err != nil {
		return nil, err
	}
	if l.port == 0 {
		l.port = 443
	}
	px := &profile.Proxy{
		Server: l.host, Port: l.port, Password: l.user, Security: "tls",
		SNI: l.q("sni"), Insecure: l.qBool("insecure", "allowinsecure"),
		Fingerprint: l.q("fp"), ALPN: splitList(l.q("alpn")),
	}
	return &profile.Profile{Kind: profile.KindAnyTLS, Name: l.fragment, Proxy: px}, nil
}

func parseSocks(s string) (*profile.Profile, error) {
	l, err := parseLinkURL(s)
	if err != nil {
		return nil, err
	}
	if l.port == 0 {
		l.port = 1080
	}
	px := &profile.Proxy{Server: l.host, Port: l.port, Username: l.user, Password: l.pass}
	if l.userRaw != "" && !l.hasPass {
		if dec, ok := decodeB64(l.userRaw); ok {
			px.Username, px.Password, _ = strings.Cut(string(dec), ":")
		}
	}
	return &profile.Profile{Kind: profile.KindSOCKS, Name: l.fragment, Proxy: px}, nil
}

// parseSSH reads panjereh's ssh:// link:
//
//	ssh://user:pass@host:22?tls=1&sni=x&payload=...&proxy=h:p&udpgw=7300#name
func parseSSH(s string) (*profile.Profile, error) {
	l, err := parseLinkURL(s)
	if err != nil {
		return nil, err
	}
	if l.port == 0 {
		l.port = 22
	}
	if l.user == "" {
		return nil, fmt.Errorf("missing user name")
	}
	c := &profile.SSH{
		Host: l.host, Port: l.port, User: l.user, Password: l.pass,
		TLS: l.qBool("tls", "ssl"), SNI: l.q("sni"),
		UDPGW: l.qInt("udpgw"), HostKey: l.q("hostkey", "host_key"),
		Connections: l.qInt("connections", "conns"),
	}
	if c.SNI != "" && l.q("tls", "ssl") == "" {
		c.TLS = true
	}
	if pl := l.q("payload"); pl != "" {
		c.Payload = pl
	} else if b := l.q("payload_b64", "payloadb64"); b != "" {
		if dec, ok := decodeB64(b); ok {
			c.Payload = string(dec)
		}
	}
	if c.Payload == "" && l.qBool("ws", "websocket") {
		c.Payload = payload.WebSocketPreset
	}
	if px := l.q("proxy"); px != "" {
		h, p, err := splitHostPort(px)
		if err != nil {
			return nil, fmt.Errorf("proxy: %w", err)
		}
		c.ProxyHost = h
		c.ProxyPort, _ = strconv.Atoi(p)
		if c.ProxyPort == 0 {
			c.ProxyPort = 8080
		}
	}
	if d := l.q("dnstt_domain", "dnstt"); d != "" {
		c.DNSTT = &profile.DNSTT{
			Domain: d, PubKey: l.q("dnstt_pubkey", "pubkey"),
			Resolver: l.q("dnstt_resolver", "resolver"),
		}
		if c.DNSTT.Resolver == "" {
			c.DNSTT.Resolver = "udp:8.8.8.8:53"
		}
	}
	return &profile.Profile{Kind: profile.KindSSH, Name: l.fragment, SSH: c}, nil
}

// parseWGLink reads the v2rayN-style wireguard:// link.
func parseWGLink(s string) (*profile.Profile, error) {
	l, err := parseLinkURL(s)
	if err != nil {
		return nil, err
	}
	if l.port == 0 {
		l.port = 51820
	}
	key := l.user
	if l.hasPass {
		key = l.user + ":" + l.pass
	}
	w := &profile.WireGuard{
		PrivateKey: key, Server: l.host, Port: l.port,
		PublicKey:    l.q("publickey", "public_key", "peer_public_key"),
		PreSharedKey: l.q("presharedkey", "pre_shared_key", "psk"),
		Address:      splitList(l.q("address", "ip")),
		MTU:          l.qInt("mtu"),
		Keepalive:    l.qInt("keepalive"),
	}
	for _, r := range splitList(l.q("reserved")) {
		n, err := strconv.Atoi(r)
		if err != nil {
			w.Reserved = nil
			break
		}
		w.Reserved = append(w.Reserved, n)
	}
	if w.PrivateKey == "" || w.PublicKey == "" {
		return nil, fmt.Errorf("missing private or public key")
	}
	if len(w.Address) == 0 {
		w.Address = []string{"172.16.0.2/32"}
	}
	return &profile.Profile{Kind: profile.KindWireGuard, Name: l.fragment, WireGuard: w}, nil
}
