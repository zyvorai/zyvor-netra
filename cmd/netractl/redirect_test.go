package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A controller (or anything answering on its address) must not be able to
// bounce the bearer token to another port on the same host: Go strips
// Authorization only when the host NAME changes.
func TestDoRequestDoesNotForwardKeyOnRedirect(t *testing.T) {
	var leaked string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("Authorization")
		w.Write([]byte("{}"))
	}))
	defer other.Close()
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/x", http.StatusTemporaryRedirect)
	}))
	defer ctrl.Close()
	useTestServer(t, ctrl.URL)
	t.Setenv("NETRA_API_KEY", "secret-key")
	if _, _, err := doRequest("GET", "/api/v1/status", nil, nil); err != nil {
		t.Logf("err: %v", err)
	}
	if leaked != "" {
		t.Fatalf("Authorization forwarded to a different origin: %q", leaked)
	}
}
