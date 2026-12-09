package importer

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/samsampour/panjereh/internal/profile"
)

func one(t *testing.T, text string) *profile.Profile {
	t.Helper()
	r := Parse(text)
	if len(r.Errors) > 0 {
		t.Fatalf("errors: %v", r.Errors)
	}
	if len(r.Profiles) != 1 {
		t.Fatalf("want 1 profile, got %d", len(r.Profiles))
	}
	return r.Profiles[0]
}

func TestVLESSReality(t *testing.T) {
	p := one(t, "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@1.2.3.4:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.speedtest.net&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=6ba85179e30d4fc2&type=tcp&headerType=none#%F0%9F%87%A9%F0%9F%87%AA%20Germany")
	if p.Kind != profile.KindVLESS || p.Proxy.Server != "1.2.3.4" || p.Proxy.Port != 443 {
		t.Fatalf("bad: %+v", p.Proxy)
	}
	if p.Proxy.Security != "reality" || p.Proxy.PublicKey == "" || p.Proxy.ShortID != "6ba85179e30d4fc2" || p.Proxy.Flow != "xtls-rprx-vision" {
		t.Fatalf("reality fields: %+v", p.Proxy)
	}
	if p.Name != "🇩🇪 Germany" {
		t.Fatalf("name %q", p.Name)
	}
}

func TestVLESSWebSocketPlus(t *testing.T) {
	p := one(t, "vless://uuid@cdn.example.com:443?type=ws&security=tls&path=%2Fws%3Fed%3D2048&host=a+b.example.com&sni=a.example.com#x")
	if p.Proxy.Network != "ws" || p.Proxy.Path != "/ws?ed=2048" || p.Proxy.Host != "a+b.example.com" {
		t.Fatalf("ws fields: %+v", p.Proxy)
	}
}

func TestVMessJSON(t *testing.T) {
	js := `{"v":"2","ps":"my vmess","add":"example.com","port":"8443","id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":0,"scy":"auto","net":"ws","type":"none","host":"example.com","path":"/v","tls":"tls","sni":"example.com"}`
	p := one(t, "vmess://"+base64.StdEncoding.EncodeToString([]byte(js)))
	if p.Kind != profile.KindVMess || p.Proxy.Port != 8443 || p.Proxy.Network != "ws" || p.Proxy.Security != "tls" || p.Name != "my vmess" {
		t.Fatalf("bad: %+v %q", p.Proxy, p.Name)
	}
}

func TestShadowsocks(t *testing.T) {
	ui := base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:pa:ss"))
	p := one(t, "ss://"+ui+"@5.6.7.8:8388#ss1")
	if p.Proxy.Method != "chacha20-ietf-poly1305" || p.Proxy.Password != "pa:ss" || p.Proxy.Port != 8388 {
		t.Fatalf("bad: %+v", p.Proxy)
	}
	legacy := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:secret@9.9.9.9:443"))
	p = one(t, "ss://"+legacy+"#old")
	if p.Proxy.Server != "9.9.9.9" || p.Proxy.Password != "secret" {
		t.Fatalf("legacy: %+v", p.Proxy)
	}
	p = one(t, "ss://2022-blake3-aes-128-gcm:abc%3D@[2001:db8::1]:443?plugin=obfs-local%3Bobfs%3Dhttp#v6")
	if p.Proxy.Server != "2001:db8::1" || p.Proxy.Password != "abc=" || p.Proxy.Plugin != "obfs-local" || p.Proxy.PluginOpts != "obfs=http" {
		t.Fatalf("2022: %+v", p.Proxy)
	}
}

func TestHysteria2(t *testing.T) {
	p := one(t, "hy2://pass@example.com:443,20000-30000/?sni=example.com&obfs=salamander&obfs-password=x&insecure=1#h")
	if p.Proxy.Ports != "443,20000-30000" || p.Proxy.Port != 443 || !p.Proxy.Insecure || p.Proxy.Obfs != "salamander" {
		t.Fatalf("bad: %+v", p.Proxy)
	}
}

func TestSSHLink(t *testing.T) {
	p := one(t, "ssh://ali:p%40ss@1.1.1.1:443?sni=zula.ir&payload=GET%20%2F%20HTTP%2F1.1%5Bcrlf%5D%5Bcrlf%5D&udpgw=7300#Iran")
	c := p.SSH
	if c.Host != "1.1.1.1" || c.Port != 443 || c.User != "ali" || c.Password != "p@ss" || !c.TLS || c.SNI != "zula.ir" || c.UDPGW != 7300 {
		t.Fatalf("bad: %+v", c)
	}
	if c.Payload != "GET / HTTP/1.1[crlf][crlf]" {
		t.Fatalf("payload %q", c.Payload)
	}
}

func TestCompactAndAccountText(t *testing.T) {
	p := one(t, "s1.example.com:22@user1:pa$s")
	if p.SSH.Host != "s1.example.com" || p.SSH.User != "user1" || p.SSH.Password != "pa$s" {
		t.Fatalf("compact: %+v", p.SSH)
	}
	text := "🌹 اکانت شما\nآی‌پی: 5.5.5.5\nپورت: ۲۲\nیوزرنیم: reza\nرمز: 1234\nUDPGW: 7300\n"
	p = one(t, text)
	if p.SSH.Host != "5.5.5.5" || p.SSH.Port != 22 || p.SSH.User != "reza" || p.SSH.Password != "1234" || p.SSH.UDPGW != 7300 {
		t.Fatalf("account: %+v", p.SSH)
	}
	p = one(t, "Host: h.example.com\nSSL Port: 443\nUsername: u\nPassword: p\nSNI: www.google.com")
	if !p.SSH.TLS || p.SSH.Port != 443 || p.SSH.SNI != "www.google.com" {
		t.Fatalf("ssl account: %+v", p.SSH)
	}
}

func TestSubscriptionBase64(t *testing.T) {
	body := "vless://u@a.com:443?security=tls#a\ntrojan://pw@b.com:443#b\nhttps://sub.example.com/x\n"
	r := Parse(base64.StdEncoding.EncodeToString([]byte(body)))
	if len(r.Profiles) != 2 || len(r.SubURLs) != 1 || len(r.Errors) != 0 {
		t.Fatalf("got %d profiles %d subs %v", len(r.Profiles), len(r.SubURLs), r.Errors)
	}
	if r.Profiles[1].Proxy.Security != "tls" {
		t.Fatalf("trojan default tls")
	}
}

func TestWireGuardConf(t *testing.T) {
	conf := `[Interface]
PrivateKey = cGFzc3dvcmRwYXNzd29yZHBhc3N3b3JkcGFzc3dvcmQ=
Address = 10.0.0.2/32, fd00::2/128
MTU = 1280
[Peer]
PublicKey = c2VydmVyc2VydmVyc2VydmVyc2VydmVyc2VydmVyMTI=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = [2001:db8::5]:51820
PersistentKeepalive = 25`
	p := one(t, conf)
	w := p.WireGuard
	if w.Server != "2001:db8::5" || w.Port != 51820 || len(w.Address) != 2 || w.Keepalive != 25 || w.MTU != 1280 {
		t.Fatalf("bad: %+v", w)
	}
}

func TestSingBoxJSON(t *testing.T) {
	js := `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"vless","tag":"de-1","server":"1.2.3.4","server_port":443,"uuid":"x"}]}`
	p := one(t, js)
	if p.Kind != profile.KindRaw || p.Name != "de-1" || p.Address() != "1.2.3.4:443" || strings.Contains(string(p.Raw), "tag") {
		t.Fatalf("bad: %+v %s", p, p.Raw)
	}
}

func TestBadLinks(t *testing.T) {
	r := Parse("vless://@:443\nfoo://bar\n")
	if len(r.Profiles) != 0 || len(r.Errors) != 2 {
		t.Fatalf("got %d profiles, errors %v", len(r.Profiles), r.Errors)
	}
}
