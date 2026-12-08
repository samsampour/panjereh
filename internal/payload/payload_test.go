package payload

import (
	"testing"
	"time"
)

func TestExpand(t *testing.T) {
	parts := Expand("GET http://[HOST]/ [protocol][crlf]Host: bug.com[crlf][crlf][split]CONNECT [host_port] [protocol][crlf][crlf]", "1.2.3.4", 22)
	if len(parts) != 2 {
		t.Fatalf("want 2 parts, got %d", len(parts))
	}
	if string(parts[0].Data) != "GET http://1.2.3.4/ HTTP/1.1\r\nHost: bug.com\r\n\r\n" || parts[0].Pause != 100*time.Millisecond {
		t.Fatalf("part 0 = %q %v", parts[0].Data, parts[0].Pause)
	}
	if string(parts[1].Data) != "CONNECT 1.2.3.4:22 HTTP/1.1\r\n\r\n" {
		t.Fatalf("part 1 = %q", parts[1].Data)
	}
}

func TestEscapesAndIPv6(t *testing.T) {
	parts := Expand(`[raw]\r\n\r\n`, "::1", 443)
	if len(parts) != 1 || string(parts[0].Data) != "CONNECT [::1]:443 HTTP/1.1\r\n\r\n" {
		t.Fatalf("got %q", parts[0].Data)
	}
}
