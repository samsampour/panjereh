// Package payload expands HTTP-injector payload templates.
//
// Placeholders (case-insensitive):
//
//	[host] [port] [host_port] [ssh]     target SSH server (host, port, host:port)
//	[protocol]                          HTTP/1.1
//	[method]                            CONNECT
//	[ua] [user_agent]                   a browser User-Agent
//	[crlf] [lf] [cr] [lfcr] [crlf*2]    line breaks
//	[raw] [netdata]                     CONNECT host:port HTTP/1.1
//	[real_raw]                          [raw][crlf][crlf]
//	[split]                             send what came before, wait 100 ms
//	[delay_split]                       send what came before, wait 1.5 s
//	[instant_split]                     send what came before, no wait
//
// The escapes \r \n are also understood, so payloads copied from other
// apps work as they are.
package payload

import (
	"strconv"
	"strings"
	"time"
)

// Part is one write to the connection, followed by a pause.
type Part struct {
	Data  []byte
	Pause time.Duration
}

// DefaultUA is used for [ua].
const DefaultUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

// WebSocketPreset upgrades to WebSocket; most SSH-over-WebSocket servers
// answer 101 and then carry raw SSH.
const WebSocketPreset = "GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==[crlf]Sec-WebSocket-Version: 13[crlf]User-Agent: [ua][crlf][crlf]"

// ConnectPreset asks an HTTP proxy to open a tunnel.
const ConnectPreset = "CONNECT [host_port] [protocol][crlf]Host: [host_port][crlf]User-Agent: [ua][crlf][crlf]"

var splits = map[string]time.Duration{
	"[split]":         100 * time.Millisecond,
	"[delay_split]":   1500 * time.Millisecond,
	"[instant_split]": 0,
}

// Expand fills the placeholders and cuts the payload at split markers.
func Expand(tpl, host string, port int) []Part {
	hp := host + ":" + strconv.Itoa(port)
	if strings.Contains(host, ":") {
		hp = "[" + host + "]:" + strconv.Itoa(port)
	}
	repl := []string{
		"[real_raw]", "CONNECT " + hp + " HTTP/1.1\r\n\r\n",
		"[raw]", "CONNECT " + hp + " HTTP/1.1",
		"[netdata]", "CONNECT " + hp + " HTTP/1.1",
		"[host_port]", hp,
		"[ssh]", hp,
		"[host]", host,
		"[port]", strconv.Itoa(port),
		"[protocol]", "HTTP/1.1",
		"[method]", "CONNECT",
		"[user_agent]", DefaultUA,
		"[ua]", DefaultUA,
		"[crlf*2]", "\r\n\r\n",
		"[crlf]", "\r\n",
		"[lfcr]", "\n\r",
		"[lf]", "\n",
		"[cr]", "\r",
		`\r`, "\r",
		`\n`, "\n",
	}

	var parts []Part
	var cur strings.Builder
	s := tpl
	for len(s) > 0 {
		if s[0] == '[' || s[0] == '\\' {
			matched := false
			for marker, pause := range splits {
				if hasPrefixFold(s, marker) {
					parts = append(parts, Part{Data: []byte(cur.String()), Pause: pause})
					cur.Reset()
					s = s[len(marker):]
					matched = true
					break
				}
			}
			if matched {
				continue
			}
			for i := 0; i < len(repl); i += 2 {
				if hasPrefixFold(s, repl[i]) {
					cur.WriteString(repl[i+1])
					s = s[len(repl[i]):]
					matched = true
					break
				}
			}
			if matched {
				continue
			}
		}
		cur.WriteByte(s[0])
		s = s[1:]
	}
	parts = append(parts, Part{Data: []byte(cur.String())})
	out := parts[:0]
	for _, p := range parts {
		if len(p.Data) > 0 || p.Pause > 0 {
			out = append(out, p)
		}
	}
	return out
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}
