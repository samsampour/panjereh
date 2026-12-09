// Package importer turns what users paste — share links, subscription
// bodies, WireGuard .conf files, sing-box JSON, or an SSH account as a
// seller sends it — into profiles.
package importer

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/samsampour/panjereh/internal/profile"
)

// Result is what Parse found.
type Result struct {
	Profiles []*profile.Profile
	// SubURLs are http(s) links, which are subscriptions.
	SubURLs []string
	Errors  []error
}

// Parse reads any supported text.
func Parse(text string) Result {
	var r Result
	parseInto(&r, text, 0)
	return r
}

func parseInto(r *Result, text string, depth int) {
	text = strings.TrimSpace(strings.TrimPrefix(text, string(rune(0xFEFF))))
	if text == "" {
		return
	}
	if strings.Contains(text, "[Interface]") && strings.Contains(text, "[Peer]") {
		p, err := ParseWireGuardConf(text)
		if err != nil {
			r.Errors = append(r.Errors, err)
		} else {
			r.Profiles = append(r.Profiles, p)
		}
		return
	}
	if text[0] == '{' || text[0] == '[' {
		ps, err := parseJSON(text)
		if err != nil {
			r.Errors = append(r.Errors, err)
		}
		r.Profiles = append(r.Profiles, ps...)
		return
	}
	if !strings.Contains(text, "://") && depth < 2 {
		if dec, ok := decodeB64(text); ok && strings.Contains(string(dec), "://") {
			parseInto(r, string(dec), depth+1)
			return
		}
	}

	var block []string
	flush := func() {
		if len(block) == 0 {
			return
		}
		if p := parseAccountText(block); p != nil {
			r.Profiles = append(r.Profiles, p)
		}
		block = nil
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			flush()
			continue
		}
		if i := strings.Index(line, "://"); i > 0 && isScheme(line[:i]) {
			flush()
			scheme := strings.ToLower(line[:i])
			if scheme == "http" || scheme == "https" {
				r.SubURLs = append(r.SubURLs, line)
				continue
			}
			p, err := ParseLink(line)
			if err != nil {
				r.Errors = append(r.Errors, err)
				continue
			}
			r.Profiles = append(r.Profiles, p)
			continue
		}
		if p := parseCompactSSH(line); p != nil {
			flush()
			r.Profiles = append(r.Profiles, p)
			continue
		}
		block = append(block, line)
	}
	flush()
}

func isScheme(s string) bool {
	if s == "" || len(s) > 16 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '+') {
			return false
		}
	}
	return true
}

// compactSSH matches "host:port@user:pass" and "host:port:user:pass",
// the one-line format SSH sellers use.
var (
	compactAt    = regexp.MustCompile(`^([A-Za-z0-9.\-]+):(\d{1,5})@([^:\s]+):(\S+)$`)
	compactColon = regexp.MustCompile(`^([A-Za-z0-9.\-]+):(\d{1,5}):([^:\s]+):(\S+)$`)
)

func parseCompactSSH(line string) *profile.Profile {
	line = faDigits(line)
	m := compactAt.FindStringSubmatch(line)
	if m == nil {
		m = compactColon.FindStringSubmatch(line)
	}
	if m == nil {
		return nil
	}
	port, _ := strconv.Atoi(m[2])
	if port <= 0 || port > 65535 {
		return nil
	}
	return &profile.Profile{
		Kind: profile.KindSSH, Name: "SSH " + m[1],
		SSH: &profile.SSH{Host: m[1], Port: port, User: m[3], Password: m[4]},
	}
}

// parseAccountText reads "Key: value" lines (English or Persian keys).
func parseAccountText(lines []string) *profile.Profile {
	c := &profile.SSH{}
	name := ""
	sslPort := 0
	for _, line := range lines {
		k, v, ok := cutKV(line)
		if !ok {
			continue
		}
		switch normKey(k) {
		case "host", "ip", "server", "serverip", "address", "hostname", "sshhost", "آیپی", "ایپی", "سرور", "هاست", "آدرس", "ادرس", "آدرسسرور":
			c.Host = strings.TrimSpace(v)
		case "port", "sshport", "پورت", "پورتssh":
			c.Port, _ = strconv.Atoi(faDigits(strings.TrimSpace(v)))
		case "sslport", "tlsport", "stunnelport", "پورتssl", "پورتtls":
			sslPort, _ = strconv.Atoi(faDigits(strings.TrimSpace(v)))
		case "user", "username", "login", "یوزر", "یوزرنیم", "نامکاربری", "کاربر":
			c.User = strings.TrimSpace(v)
		case "pass", "password", "رمز", "پسورد", "رمزعبور", "کلمهعبور":
			c.Password = strings.TrimSpace(v)
		case "sni", "bughost", "servername", "اسانآی":
			c.SNI = strings.TrimSpace(v)
		case "payload", "پیلود":
			c.Payload = strings.TrimSpace(v)
		case "proxy", "remoteproxy", "پروکسی":
			h, p, err := splitHostPort(strings.TrimSpace(v))
			if err == nil {
				c.ProxyHost = h
				c.ProxyPort, _ = strconv.Atoi(p)
			}
		case "udpgw", "badvpn", "udpgwport":
			c.UDPGW, _ = strconv.Atoi(faDigits(strings.TrimSpace(v)))
		case "name", "remark", "نام", "اسم":
			name = strings.TrimSpace(v)
		}
	}
	if c.Port == 0 && sslPort != 0 {
		c.Port = sslPort
		c.TLS = true
	}
	if c.Host == "" || c.User == "" {
		return nil
	}
	if c.Port == 0 {
		c.Port = 22
	}
	if c.SNI != "" {
		c.TLS = true
	}
	if name == "" {
		name = "SSH " + c.Host
	}
	return &profile.Profile{Kind: profile.KindSSH, Name: name, SSH: c}
}

func cutKV(line string) (string, string, bool) {
	i := strings.IndexAny(line, ":=：")
	if i <= 0 {
		return "", "", false
	}
	sep := 1
	if strings.HasPrefix(line[i:], "：") {
		sep = len("：")
	}
	return line[:i], line[i+sep:], true
}

func normKey(k string) string {
	k = strings.ToLower(k)
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r == 'ي':
			return 'ی'
		case r == 'ك':
			return 'ک'
		case r >= 0x0600 && r <= 0x06FF && r != 'ـ':
			return r
		}
		return -1
	}, k)
}

func faDigits(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '۰' && r <= '۹':
			return '0' + (r - '۰')
		case r >= '٠' && r <= '٩':
			return '0' + (r - '٠')
		}
		return r
	}, s)
}

// ParseWireGuardConf reads a wg-quick style configuration.
func ParseWireGuardConf(text string) (*profile.Profile, error) {
	w := &profile.WireGuard{}
	section := ""
	name := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if n, ok := strings.CutPrefix(line, "# Name"); ok && name == "" {
				name = strings.TrimSpace(strings.TrimLeft(n, "=: "))
			}
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch section + "." + k {
		case "interface.privatekey":
			w.PrivateKey = v
		case "interface.address":
			w.Address = append(w.Address, splitList(v)...)
		case "interface.mtu":
			w.MTU, _ = strconv.Atoi(v)
		case "peer.publickey":
			w.PublicKey = v
		case "peer.presharedkey":
			w.PreSharedKey = v
		case "peer.allowedips":
			w.AllowedIPs = append(w.AllowedIPs, splitList(v)...)
		case "peer.persistentkeepalive":
			w.Keepalive, _ = strconv.Atoi(v)
		case "peer.endpoint":
			h, p, err := splitHostPort(v)
			if err != nil {
				return nil, fmt.Errorf("wireguard endpoint: %w", err)
			}
			w.Server = h
			w.Port, _ = strconv.Atoi(p)
		}
	}
	if w.PrivateKey == "" || w.PublicKey == "" || w.Server == "" || w.Port == 0 {
		return nil, fmt.Errorf("wireguard config: need PrivateKey, PublicKey and Endpoint")
	}
	if name == "" {
		name = "WireGuard " + w.Server
	}
	return &profile.Profile{Kind: profile.KindWireGuard, Name: name, WireGuard: w}, nil
}

var rawTypes = map[string]bool{
	"vless": true, "vmess": true, "trojan": true, "shadowsocks": true, "hysteria2": true,
	"hysteria": true, "tuic": true, "anytls": true, "socks": true, "http": true, "ssh": true,
	"wireguard": true, "shadowtls": true, "naive": true, "tor": true,
}

// parseJSON reads sing-box JSON: a whole config, one outbound, or a list.
func parseJSON(text string) ([]*profile.Profile, error) {
	var any interface{}
	if err := json.Unmarshal([]byte(text), &any); err != nil {
		return nil, fmt.Errorf("json: %w", err)
	}
	var items []map[string]interface{}
	collect := func(v interface{}) {
		if arr, ok := v.([]interface{}); ok {
			for _, x := range arr {
				if m, ok := x.(map[string]interface{}); ok {
					items = append(items, m)
				}
			}
		}
	}
	switch v := any.(type) {
	case map[string]interface{}:
		if _, ok := v["outbounds"]; ok {
			if ob, ok := v["outbounds"].([]interface{}); ok && len(ob) > 0 {
				if m, ok := ob[0].(map[string]interface{}); ok {
					if _, xray := m["protocol"]; xray {
						return nil, fmt.Errorf("Xray JSON configs are not supported yet; import the share link instead")
					}
				}
			}
			collect(v["outbounds"])
			collect(v["endpoints"])
		} else {
			items = append(items, v)
		}
	case []interface{}:
		collect(v)
	}
	var out []*profile.Profile
	for _, m := range items {
		typ, _ := m["type"].(string)
		if !rawTypes[typ] {
			continue
		}
		tag, _ := m["tag"].(string)
		delete(m, "tag")
		delete(m, "detour")
		b, _ := json.Marshal(m)
		p := &profile.Profile{Kind: profile.KindRaw, Name: tag, Raw: b}
		if p.Name == "" {
			p.Name = typ + " " + p.Address()
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("json: no usable outbounds found")
	}
	return out, nil
}
