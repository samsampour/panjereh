package core

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samsampour/panjereh/internal/importer"
	"github.com/samsampour/panjereh/internal/profile"
)

func parse(t *testing.T, link string) *profile.Profile {
	t.Helper()
	r := importer.Parse(link)
	if len(r.Profiles) != 1 {
		t.Fatalf("parse %q: %v", link, r.Errors)
	}
	return r.Profiles[0]
}

func build(t *testing.T, p *profile.Profile, up Upstream, s profile.Settings) map[string]any {
	t.Helper()
	b, err := BuildSingBox(p, up, Options{Settings: s, Mark: 0x474f5a, DirectDNS: "192.168.1.1", ClashAPI: "127.0.0.1:9999", Secret: "x"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func outboundOf(m map[string]any) map[string]any {
	for _, k := range []string{"outbounds", "endpoints"} {
		if arr, ok := m[k].([]any); ok {
			for _, x := range arr {
				o := x.(map[string]any)
				if o["tag"] == "proxy" {
					return o
				}
			}
		}
	}
	return nil
}

func TestVLESSRealityOutbound(t *testing.T) {
	p := parse(t, "vless://u@1.2.3.4:443?security=reality&sni=www.speedtest.net&pbk=KEY&sid=ab&flow=xtls-rprx-vision&type=tcp#x")
	m := build(t, p, Upstream{}, profile.DefaultSettings())
	o := outboundOf(m)
	tls := o["tls"].(map[string]any)
	if o["type"] != "vless" || tls["server_name"] != "www.speedtest.net" || tls["reality"].(map[string]any)["public_key"] != "KEY" {
		t.Fatalf("bad outbound %v", o)
	}
	if tls["utls"].(map[string]any)["fingerprint"] != "chrome" {
		t.Fatalf("reality needs utls: %v", tls)
	}
	route := m["route"].(map[string]any)
	if route["default_mark"].(float64) != 0x474f5a || route["final"] != "proxy" {
		t.Fatalf("route %v", route)
	}
	in := m["inbounds"].([]any)[0].(map[string]any)
	if in["type"] != "tun" || in["strict_route"] != true {
		t.Fatalf("tun %v", in)
	}
}

func TestWebSocketEarlyData(t *testing.T) {
	p := parse(t, "vmess://"+b64(`{"add":"cdn.x.com","port":443,"id":"u","net":"ws","path":"/a?ed=2048","host":"h.x.com","tls":"tls"}`))
	o := outboundOf(build(t, p, Upstream{}, profile.DefaultSettings()))
	tr := o["transport"].(map[string]any)
	if tr["path"] != "/a" || tr["max_early_data"].(float64) != 2048 || o["tls"].(map[string]any)["server_name"] != "h.x.com" {
		t.Fatalf("ws %v", o)
	}
}

func TestSSHUpstreamWithoutUDP(t *testing.T) {
	p := parse(t, "ssh://u:p@1.1.1.1:22#s")
	s := profile.DefaultSettings()
	s.SplitMode = profile.SplitBypass
	s.SplitApps = []string{"telegram-desktop", "/usr/bin/curl"}
	s.BypassIran = true
	m := build(t, p, Upstream{SocksPort: 4444}, s)
	o := outboundOf(m)
	if o["type"] != "socks" || o["network"] != "tcp" || o["bind_interface"] != "lo" {
		t.Fatalf("socks %v", o)
	}
	js, _ := json.Marshal(m["route"])
	for _, want := range []string{`"process_name":["telegram-desktop"]`, `"process_path":["/usr/bin/curl"]`, `"network":"udp"`, `"domain_suffix":["ir"]`} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("route lacks %s: %s", want, js)
		}
	}
}

func TestSplitOnlyAndProxyMode(t *testing.T) {
	p := parse(t, "trojan://pw@t.example.com:443#t")
	s := profile.DefaultSettings()
	s.Mode = profile.ModeProxy
	s.SplitMode = profile.SplitOnly
	s.SplitApps = []string{"firefox"}
	m := build(t, p, Upstream{}, s)
	route := m["route"].(map[string]any)
	if route["final"] != "direct" || route["default_mark"] != nil {
		t.Fatalf("route %v", route)
	}
	for _, x := range m["inbounds"].([]any) {
		if x.(map[string]any)["type"] == "tun" {
			t.Fatal("proxy mode must not create a TUN")
		}
	}
	dns := m["dns"].(map[string]any)
	if dns["servers"].([]any)[1].(map[string]any)["type"] != "local" {
		t.Fatalf("proxy mode direct DNS should be local: %v", dns)
	}
}

func TestWireGuardEndpoint(t *testing.T) {
	p := parse(t, "wireguard://cHJpdg%3D%3D@9.9.9.9:2408?publickey=cHVi&address=172.16.0.2/32&reserved=1,2,3#w")
	m := build(t, p, Upstream{}, profile.DefaultSettings())
	if _, ok := m["endpoints"]; !ok {
		t.Fatal("wireguard must be an endpoint")
	}
	o := outboundOf(m)
	if o["private_key"] != "cHJpdg==" {
		t.Fatalf("wg %v", o)
	}
}

func TestXrayForXHTTP(t *testing.T) {
	p := parse(t, "vless://u@x.example.com:443?type=xhttp&security=tls&sni=x.example.com&path=%2Fx&mode=packet-up#x")
	if !NeedsXray(p) {
		t.Fatal("xhttp needs xray")
	}
	b, err := BuildXray(p, 5555, 0x474f5a)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"network": "xhttp"`, `"mode": "packet-up"`, `"mark": 4673370`, `"port": 5555`} {
		if !strings.Contains(s, want) {
			t.Fatalf("xray config lacks %s:\n%s", want, s)
		}
	}
	if NeedsXray(parse(t, "vless://u@x.com:443?type=ws&security=tls#y")) {
		t.Fatal("ws does not need xray")
	}
}

func TestDNSServerSpecs(t *testing.T) {
	for spec, typ := range map[string]string{"1.1.1.1": "tcp", "https://dns.google/dns-query": "https", "tls://1.1.1.1": "tls"} {
		d, err := dnsServer(spec)
		if err != nil || d["type"] != typ {
			t.Fatalf("%s: %v %v", spec, d, err)
		}
	}
	if _, err := dnsServer("ftp://x"); err == nil {
		t.Fatal("want error")
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// TestDump writes sample configs to $PANJEREH_DUMP for checking with the
// real cores (see test/e2e).
func TestDump(t *testing.T) {
	dir := os.Getenv("PANJEREH_DUMP")
	if dir == "" {
		t.Skip("PANJEREH_DUMP not set")
	}
	links := map[string]string{
		"vless-reality": "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@1.2.3.4:443?security=reality&sni=www.speedtest.net&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=6ba85179e30d4fc2&flow=xtls-rprx-vision&type=tcp#a",
		"vmess-ws":      "vmess://" + b64(`{"add":"cdn.x.com","port":443,"id":"d342d11e-d424-4583-b36e-524ab1f0afa4","net":"ws","path":"/a?ed=2048","host":"h.x.com","tls":"tls"}`),
		"trojan-grpc":   "trojan://pw@t.example.com:443?type=grpc&serviceName=svc&sni=t.example.com#t",
		"ss":            "ss://" + b64("chacha20-ietf-poly1305:secret") + "@5.6.7.8:8388#s",
		"hy2":           "hy2://pass@example.com:443,20000-30000/?sni=example.com&obfs=salamander&obfs-password=x#h",
		"tuic":          "tuic://d342d11e-d424-4583-b36e-524ab1f0afa4:pw@example.com:443?congestion_control=bbr&alpn=h3#u",
		"wg":            "wireguard://cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5MTI%3D@9.9.9.9:2408?publickey=cHVibGlja2V5cHVibGlja2V5cHVibGlja2V5cHViMTI%3D&address=172.16.0.2/32&reserved=1,2,3#w",
		"ssh":           "ssh://u:p@1.1.1.1:22#s",
	}
	for name, link := range links {
		p := parse(t, link)
		s := profile.DefaultSettings()
		s.BypassIran = true
		s.SplitMode = profile.SplitBypass
		s.SplitApps = []string{"curl", "/usr/bin/wget"}
		up := Upstream{}
		if p.Kind == profile.KindSSH {
			up.SocksPort = 4444
		}
		b, err := BuildSingBox(p, up, Options{Settings: s, Mark: 0x474f5a, DirectDNS: "192.168.1.1", ClashAPI: "127.0.0.1:9999", Secret: "x", HelperPaths: []string{"/usr/lib/panjereh/dnstt-client"}})
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, "sb-"+name+".json"), b, 0o644)
	}
	x := parse(t, "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@x.example.com:443?type=xhttp&security=reality&sni=x.example.com&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=ab&path=%2Fx&mode=auto#x")
	b, _ := BuildXray(x, 5555, 0x474f5a)
	os.WriteFile(filepath.Join(dir, "xray-xhttp.json"), b, 0o644)
	k := parse(t, "vmess://"+b64(`{"add":"k.x.com","port":443,"id":"d342d11e-d424-4583-b36e-524ab1f0afa4","net":"tcp","type":"http","host":"a.com","path":"/"}`))
	b, _ = BuildXray(k, 5556, 0)
	os.WriteFile(filepath.Join(dir, "xray-tcphttp.json"), b, 0o644)
}
