package core

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/samsampour/panjereh/internal/profile"
)

// BuildXray returns an Xray config that serves a local SOCKS5 proxy on
// 127.0.0.1:socksPort and sends everything to the profile's server. It
// is used for transports sing-box lacks (XHTTP, mKCP, TCP HTTP header,
// VLESS encryption). Sockets get the routing mark so they skip the TUN.
func BuildXray(p *profile.Profile, socksPort, mark int) ([]byte, error) {
	px := p.Proxy
	if px == nil {
		return nil, fmt.Errorf("profile %q is not a V2Ray-type profile", p.Name)
	}
	ob := obj{"tag": "proxy"}
	switch p.Kind {
	case profile.KindVLESS:
		enc := px.Encryption
		if enc == "" {
			enc = "none"
		}
		user := obj{"id": px.UUID, "encryption": enc}
		if px.Flow != "" {
			user["flow"] = px.Flow
		}
		ob["protocol"] = "vless"
		ob["settings"] = obj{"vnext": []obj{{"address": px.Server, "port": px.Port, "users": []obj{user}}}}
	case profile.KindVMess:
		sec := px.Method
		if sec == "" {
			sec = "auto"
		}
		ob["protocol"] = "vmess"
		ob["settings"] = obj{"vnext": []obj{{"address": px.Server, "port": px.Port,
			"users": []obj{{"id": px.UUID, "alterId": px.AlterID, "security": sec}}}}}
	case profile.KindTrojan:
		ob["protocol"] = "trojan"
		ob["settings"] = obj{"servers": []obj{{"address": px.Server, "port": px.Port, "password": px.Password}}}
	default:
		return nil, fmt.Errorf("Xray helper does not handle %s", p.Kind)
	}

	network := px.Network
	if network == "" || network == "tcp" {
		network = "raw"
	}
	ss := obj{"network": network}
	switch network {
	case "xhttp":
		x := obj{"path": orSlash(px.Path)}
		if px.Host != "" {
			x["host"] = px.Host
		}
		if px.Mode != "" {
			x["mode"] = px.Mode
		}
		if len(px.Extra) > 0 {
			var extra any
			if json.Unmarshal(px.Extra, &extra) == nil {
				x["extra"] = extra
			}
		}
		ss["xhttpSettings"] = x
	case "kcp":
		k := obj{}
		if px.HeaderType != "" {
			k["header"] = obj{"type": px.HeaderType}
		}
		if px.Seed != "" {
			k["seed"] = px.Seed
		}
		ss["kcpSettings"] = k
	case "raw":
		if px.HeaderType == "http" {
			req := obj{"path": []string{orSlash(px.Path)}}
			if px.Host != "" {
				req["headers"] = obj{"Host": splitComma(px.Host)}
			}
			ss["rawSettings"] = obj{"header": obj{"type": "http", "request": req}}
		}
	case "ws":
		ss["wsSettings"] = obj{"path": orSlash(px.Path), "host": px.Host}
	case "grpc":
		ss["grpcSettings"] = obj{"serviceName": px.ServiceName, "multiMode": strings.EqualFold(px.Mode, "multi")}
	case "httpupgrade":
		ss["httpupgradeSettings"] = obj{"path": orSlash(px.Path), "host": px.Host}
	}

	fp := px.Fingerprint
	switch px.Security {
	case "tls":
		t := obj{"serverName": serverName(px)}
		if px.Insecure {
			t["allowInsecure"] = true
		}
		if len(px.ALPN) > 0 {
			t["alpn"] = px.ALPN
		}
		if fp == "" {
			fp = "chrome"
		}
		t["fingerprint"] = fp
		ss["security"] = "tls"
		ss["tlsSettings"] = t
	case "reality":
		if fp == "" {
			fp = "chrome"
		}
		ss["security"] = "reality"
		ss["realitySettings"] = obj{
			"serverName": serverName(px), "fingerprint": fp,
			"publicKey": px.PublicKey, "shortId": px.ShortID, "spiderX": px.SpiderX,
		}
	default:
		ss["security"] = "none"
	}
	if mark != 0 {
		ss["sockopt"] = obj{"mark": mark}
	}
	ob["streamSettings"] = ss

	cfg := obj{
		"log": obj{"loglevel": "warning"},
		"inbounds": []obj{{
			"tag": "socks-in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks",
			"settings": obj{"auth": "noauth", "udp": true},
		}},
		"outbounds": []obj{ob},
	}
	return json.MarshalIndent(cfg, "", "  ")
}
