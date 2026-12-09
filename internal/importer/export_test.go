package importer

import (
	"reflect"
	"testing"
)

// Every link must survive export and import unchanged.
func TestRoundTrip(t *testing.T) {
	links := []string{
		"vless://d342d11e-d424-4583-b36e-524ab1f0afa4@1.2.3.4:443?security=reality&sni=www.speedtest.net&fp=chrome&pbk=KEY&sid=ab&flow=xtls-rprx-vision&type=tcp#R%C3%A9alit%C3%A9",
		"vless://u@x.example.com:443?type=xhttp&security=tls&path=%2Fx&mode=packet-up#x",
		"trojan://p%40ss@t.example.com:443?type=grpc&serviceName=svc&sni=t.example.com#t",
		"ss://YWVzLTI1Ni1nY206c2VjcmV0@9.9.9.9:443#ss",
		"hy2://pass@example.com:443?sni=example.com&obfs=salamander&obfs-password=x&insecure=1#h",
		"tuic://uuid:pw@example.com:443?congestion_control=bbr&alpn=h3#u",
		"ssh://ali:p%40ss@1.1.1.1:443?sni=zula.ir&payload=GET%20%2F%20HTTP%2F1.1%5Bcrlf%5D%5Bcrlf%5D&udpgw=7300&proxy=10.0.0.1:8080#Iran",
		"wireguard://cHJpdg%3D%3D@9.9.9.9:2408?publickey=cHVi&address=172.16.0.2/32&reserved=1,2,3#w",
	}
	for _, l := range links {
		a, err := ParseLink(l)
		if err != nil {
			t.Fatalf("%s: %v", l, err)
		}
		out, err := ToLink(a)
		if err != nil {
			t.Fatalf("export %s: %v", l, err)
		}
		b, err := ParseLink(out)
		if err != nil {
			t.Fatalf("re-import %s: %v", out, err)
		}
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("round trip changed %s\n a=%+v %+v %+v\n b=%+v %+v %+v\n via %s", l, a, a.Proxy, a.SSH, b, b.Proxy, b.SSH, out)
		}
	}
}
