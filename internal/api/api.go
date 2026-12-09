// Package api holds the types of the daemon's HTTP API and a client for
// it over the Unix socket.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/samsampour/panjereh/internal/profile"
)

// Connection states.
const (
	StateDisconnected = "disconnected"
	StateConnecting   = "connecting"
	StateConnected    = "connected"
	StateReconnecting = "reconnecting"
)

// Status is GET /api/status.
type Status struct {
	State       string    `json:"state"`
	ProfileID   string    `json:"profile_id,omitempty"`
	ProfileName string    `json:"profile_name,omitempty"`
	Since       time.Time `json:"since,omitempty"`
	Error       string    `json:"error,omitempty"`
	Mode        string    `json:"mode"`
	KillSwitch  bool      `json:"kill_switch_active"`
	Up          int64     `json:"up"`
	Down        int64     `json:"down"`
	UpRate      int64     `json:"up_rate"`
	DownRate    int64     `json:"down_rate"`
	ProxyAddr   string    `json:"proxy_addr,omitempty"`
	Version     string    `json:"version"`
	Core        string    `json:"core,omitempty"`
	Root        bool      `json:"root"`
}

// ImportRequest is POST /api/import.
type ImportRequest struct {
	Text string `json:"text"`
}

// ImportResult is its answer.
type ImportResult struct {
	Added  int      `json:"added"`
	Subs   int      `json:"subscriptions"`
	Errors []string `json:"errors,omitempty"`
}

// IDRequest names a profile.
type IDRequest struct {
	ID string `json:"id"`
}

// PingRequest lists profiles to test; empty means all.
type PingRequest struct {
	IDs []string `json:"ids"`
}

// PingResult maps profile id to milliseconds (-1 failed, -2 UDP-only).
type PingResult map[string]int

// TestResult is POST /api/test: a real request through the tunnel.
type TestResult struct {
	MS    int    `json:"ms"`
	Error string `json:"error,omitempty"`
}

// SubRequest adds a subscription.
type SubRequest struct {
	URL       string `json:"url"`
	Name      string `json:"name,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

// Logs is GET /api/logs.
type Logs struct {
	Lines []string `json:"lines"`
	Seq   uint64   `json:"seq"`
}

// Apps is GET /api/apps: programs for the split tunnelling list.
type Apps struct {
	Desktop []App    `json:"desktop"`
	Running []string `json:"running"`
}

// App is an installed desktop application.
type App struct {
	Name    string `json:"name"`
	Process string `json:"process"`
	Icon    string `json:"icon,omitempty"`
}

// UICode is POST /api/ui-code (Unix socket only).
type UICode struct {
	URL string `json:"url"`
}

// LinkResult is GET /api/profiles/{id}/link.
type LinkResult struct {
	Link string `json:"link"`
}

// Error is the body of a failed request.
type Error struct {
	Error string `json:"error"`
}

// Re-exported so the CLI needs only this package.
type (
	Profile      = profile.Profile
	Subscription = profile.Subscription
	Settings     = profile.Settings
)

// SocketPaths are where the daemon's socket may be, system service first.
func SocketPaths() []string {
	paths := []string{"/run/panjereh/panjereh.sock"}
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		paths = append(paths, filepath.Join(d, "panjereh", "panjereh.sock"))
	}
	return paths
}

// Client talks to the daemon.
type Client struct {
	Socket string
	hc     *http.Client
}

// ErrNoDaemon means no socket was found.
var ErrNoDaemon = errors.New("the panjereh service is not running (start it: sudo systemctl start panjereh)")

// Dial finds the daemon socket.
func Dial(socket string) (*Client, error) {
	if socket == "" {
		for _, p := range SocketPaths() {
			if _, err := os.Stat(p); err == nil {
				socket = p
				break
			}
		}
	}
	if socket == "" {
		return nil, ErrNoDaemon
	}
	c := &Client{Socket: socket}
	c.hc = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}}
	return c, nil
}

// Do sends a request; in and out may be nil.
func (c *Client) Do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://panjereh"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		var oe *net.OpError
		if errors.As(err, &oe) && errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("no permission to use %s: run with sudo, or add yourself to the panjereh group (sudo usermod -aG panjereh $USER) and log in again", c.Socket)
		}
		if errors.As(err, &oe) {
			return ErrNoDaemon
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		var e Error
		if json.NewDecoder(resp.Body).Decode(&e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("daemon answered %s", resp.Status)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}
