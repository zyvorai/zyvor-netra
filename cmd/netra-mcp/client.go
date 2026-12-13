// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// client is a minimal HTTP client for Netra's controller API, mirroring
// cmd/netractl's env-var conventions (NETRA_URL, NETRA_API_KEY,
// NETRA_TLS_INSECURE) so an operator who already runs netractl needs no
// new configuration to also run netra-mcp.
type client struct {
	base       string
	apiKey     string
	actor      string
	httpClient *http.Client
}

// maxResponseBytes caps how much of a controller response is read and handed
// to the model.
const maxResponseBytes = 4 << 20

func newClient() *client {
	base := strings.TrimRight(env("NETRA_URL", "https://127.0.0.1:30870"), "/")
	hc := &http.Client{Timeout: 20 * time.Second, CheckRedirect: sameOriginRedirect}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("NETRA_TLS_INSECURE")), "true") {
		hc.Transport = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}} // explicit local/self-signed opt-in
	}
	return &client{
		base:       base,
		apiKey:     os.Getenv("NETRA_API_KEY"),
		actor:      env("NETRA_MCP_ACTOR", "mcp:hermes"),
		httpClient: hc,
	}
}

// sameOriginRedirect keeps the bearer key on the controller's own origin. Go
// strips Authorization only when the host name changes, so a redirect to
// another port or from https to http would still carry it.
func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if req.URL.Scheme != via[0].URL.Scheme || req.URL.Host != via[0].URL.Host {
		return http.ErrUseLastResponse
	}
	return nil
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// do performs one HTTP call against the controller. A non-nil error
// means the request never got a response (DNS/connect/TLS/timeout); a
// non-2xx status is returned as a normal (body, status, nil) result for
// the caller to translate into an MCP isError result, since it's a
// meaningful answer from the controller, not a transport failure.
func (c *client) do(ctx context.Context, method, path string, body []byte, extra map[string]string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	req.Header.Set("X-Netra-Actor", c.actor)
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(out) > maxResponseBytes {
		return nil, resp.StatusCode, fmt.Errorf("controller response exceeds %d bytes; narrow the query", maxResponseBytes)
	}
	return out, resp.StatusCode, nil
}
