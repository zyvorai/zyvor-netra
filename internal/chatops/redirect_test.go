// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package chatops

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A redirect from the controller must not carry the chatops API key to
// another port: Go strips Authorization only when the host name changes.
func TestClientDoesNotFollowRedirectWithAPIKey(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
	}))
	defer other.Close()
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/api/v1/status", http.StatusTemporaryRedirect)
	}))
	defer ctrl.Close()

	c := NewClient(ctrl.URL, "secret-key")
	_, status, err := c.Do(context.Background(), http.MethodGet, "/api/v1/status", nil, "chatops:u")
	if err != nil {
		t.Fatal(err)
	}
	if leaked.Load() {
		t.Fatal("API key was sent to the redirect target")
	}
	if status != http.StatusTemporaryRedirect {
		t.Fatalf("status = %d, want the 307 returned as is", status)
	}
}
