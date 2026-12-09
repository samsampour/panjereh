package core

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// Traffic is the total bytes moved through sing-box.
type Traffic struct {
	Up, Down int64
}

// ReadTraffic asks sing-box's Clash API for the running totals.
func ReadTraffic(ctx context.Context, addr, secret string) (Traffic, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/connections", nil)
	if err != nil {
		return Traffic{}, err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return Traffic{}, err
	}
	defer resp.Body.Close()
	var v struct {
		Up   int64 `json:"uploadTotal"`
		Down int64 `json:"downloadTotal"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return Traffic{}, err
	}
	return Traffic{Up: v.Up, Down: v.Down}, nil
}
