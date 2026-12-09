// Package sub downloads subscriptions.
package sub

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/samsampour/panjereh/internal/importer"
	"github.com/samsampour/panjereh/internal/profile"
)

// DefaultUA makes panels (Marzban, 3x-ui, Hiddify ...) answer with the
// plain base64 list of share links, which every client understands.
const DefaultUA = "v2rayN/7.10 (panjereh)"

// Fetched is a downloaded subscription.
type Fetched struct {
	Profiles []*profile.Profile
	Errors   []error
	Info     Info
	Title    string
}

// Info is the subscription-userinfo header.
type Info struct {
	Upload, Download, Total, Expire int64
	IntervalHours                   int
}

// Fetch downloads and parses a subscription.
func Fetch(ctx context.Context, client *http.Client, url, ua string) (*Fetched, error) {
	if ua == "" {
		ua = DefaultUA
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("server answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	r := importer.Parse(string(body))
	f := &Fetched{Profiles: r.Profiles, Errors: r.Errors}
	f.Info = parseUserInfo(resp.Header.Get("Subscription-Userinfo"))
	if h, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Profile-Update-Interval"))); err == nil {
		f.Info.IntervalHours = h
	}
	f.Title = decodeTitle(resp.Header.Get("Profile-Title"))
	if len(f.Profiles) == 0 {
		if len(r.Errors) > 0 {
			return f, fmt.Errorf("no usable servers: %v", r.Errors[0])
		}
		return f, fmt.Errorf("no servers found in the subscription")
	}
	return f, nil
}

func parseUserInfo(h string) Info {
	var in Info
	for _, part := range strings.Split(h, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "upload":
			in.Upload = n
		case "download":
			in.Download = n
		case "total":
			in.Total = n
		case "expire":
			in.Expire = n
		}
	}
	return in
}

// decodeTitle handles "base64:..." titles some panels send.
func decodeTitle(t string) string {
	t = strings.TrimSpace(t)
	if b, ok := strings.CutPrefix(t, "base64:"); ok {
		if dec, ok := importer.DecodeBase64(b); ok {
			return string(dec)
		}
	}
	return t
}
