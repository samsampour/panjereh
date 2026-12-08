package importer

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// link is a forgiving split of a share link. Real-world links are often
// not valid URLs (unescaped '#' or '+' in values, base64 user info with
// '/', ports lists), so net/url is not used for the outer structure.
type link struct {
	scheme   string
	user     string
	pass     string
	hasPass  bool
	userRaw  string
	host     string
	portRaw  string
	port     int
	path     string
	query    map[string]string
	fragment string
}

func parseLinkURL(s string) (*link, error) {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		return nil, fmt.Errorf("not a link")
	}
	l := &link{scheme: strings.ToLower(scheme), query: map[string]string{}}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		l.fragment = unescape(rest[i+1:])
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		l.query = parseQuery(rest[i+1:])
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		l.userRaw = rest[:i]
		rest = rest[i+1:]
		u, p, has := strings.Cut(l.userRaw, ":")
		l.user, l.pass, l.hasPass = unescape(u), unescape(p), has
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		l.path = rest[i:]
		rest = rest[:i]
	}
	host, port, err := splitHostPort(rest)
	if err != nil {
		return nil, err
	}
	l.host, l.portRaw = host, port
	if port != "" {
		first := port
		if j := strings.IndexAny(first, ",-"); j >= 0 {
			first = first[:j]
		}
		n, err := strconv.Atoi(first)
		if err != nil || n <= 0 || n > 65535 {
			return nil, fmt.Errorf("bad port %q", port)
		}
		l.port = n
	}
	if l.host == "" {
		return nil, fmt.Errorf("missing server address")
	}
	return l, nil
}

func splitHostPort(s string) (host, port string, err error) {
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return "", "", fmt.Errorf("bad IPv6 address %q", s)
		}
		host = s[1:end]
		rest := s[end+1:]
		if strings.HasPrefix(rest, ":") {
			port = rest[1:]
		}
		return host, port, nil
	}
	if strings.Count(s, ":") > 1 && !strings.ContainsAny(s, ",-") {
		// bare IPv6 without brackets and without a port
		return s, "", nil
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		return s[:i], s[i+1:], nil
	}
	return s, "", nil
}

// parseQuery splits a query string without turning '+' into spaces.
func parseQuery(q string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(q, "&") {
		k, v, _ := strings.Cut(part, "=")
		k = strings.ToLower(unescape(k))
		if k == "" {
			continue
		}
		if _, dup := out[k]; !dup {
			out[k] = unescape(v)
		}
	}
	return out
}

func unescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

func (l *link) q(keys ...string) string {
	for _, k := range keys {
		if v, ok := l.query[k]; ok && v != "" {
			return v
		}
	}
	return ""
}

func (l *link) qInt(keys ...string) int {
	n, _ := strconv.Atoi(l.q(keys...))
	return n
}

func (l *link) qBool(keys ...string) bool {
	return truthy(l.q(keys...))
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// decodeB64 accepts standard and URL-safe base64, padded or not,
// with line breaks.
func decodeB64(s string) ([]byte, bool) {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', ' ', '\t':
			return -1
		}
		return r
	}, s)
	s = strings.TrimRight(s, "=")
	if s == "" {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, true
		}
	}
	return nil, false
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// DecodeBase64 is the forgiving base64 decoder used for links.
func DecodeBase64(s string) ([]byte, bool) { return decodeB64(s) }
