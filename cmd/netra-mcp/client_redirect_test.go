package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientDoesNotForwardKeyOnRedirect(t *testing.T) {
	var leaked string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("Authorization")
	}))
	defer other.Close()
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/x", http.StatusTemporaryRedirect)
	}))
	defer ctrl.Close()
	t.Setenv("NETRA_URL", ctrl.URL)
	t.Setenv("NETRA_API_KEY", "secret-key")
	c := newClient()
	_, _, _ = c.do(context.Background(), "GET", "/api/v1/status", nil, nil)
	if leaked != "" {
		t.Fatalf("Authorization forwarded to a different origin: %q", leaked)
	}
}
