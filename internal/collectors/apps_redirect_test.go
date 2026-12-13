// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package collectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A scrape target that redirects must not carry the bearer token to a
// different origin, even one on the same host (another port is another
// service).
func TestHTTPGetDoesNotForwardCredentialsOnRedirect(t *testing.T) {
	var leaked atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store(r.Header.Get("Authorization"))
		_, _ = w.Write([]byte("ok"))
	}))
	defer other.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/x", http.StatusFound)
	}))
	defer src.Close()
	t.Setenv("AUDIT_TOKEN", "s3cret")
	c := AppConfig{BearerEnv: "AUDIT_TOKEN"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = c.httpGet(ctx, src.URL)
	if v, _ := leaked.Load().(string); v != "" {
		t.Fatalf("Authorization forwarded to a different origin on redirect: %q", v)
	}
}
