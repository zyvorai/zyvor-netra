// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package safehttp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

func req(t *testing.T, raw string) *http.Request {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Request{URL: u}
}

func TestSameOriginRedirectPolicy(t *testing.T) {
	first := req(t, "https://peer.example:8443/api/v1/fleet")
	for _, c := range []struct {
		to      string
		allowed bool
	}{
		{"https://peer.example:8443/other", true},
		{"https://peer.example:9443/api", false}, // another port keeps non-Authorization headers
		{"http://peer.example:8443/api", false},  // downgrade to cleartext
		{"https://evil.example:8443/api", false}, // another host
	} {
		err := SameOriginRedirect(req(t, c.to), []*http.Request{first})
		if (err == nil) != c.allowed {
			t.Errorf("redirect to %s: err=%v, allowed=%v", c.to, err, c.allowed)
		}
		if err != nil && err != http.ErrUseLastResponse {
			t.Errorf("redirect to %s: %v, want ErrUseLastResponse", c.to, err)
		}
	}
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = first
	}
	if SameOriginRedirect(req(t, "https://peer.example:8443/x"), via) == nil {
		t.Error("ten redirects in a row must stop")
	}
}

// End to end: a credentialed request must not reach a redirect target on
// another origin, even though Go would forward a non-Authorization header there.
func TestClientDoesNotCarryTheKeyToAnotherOrigin(t *testing.T) {
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "" {
			leaked.Store(true)
		}
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()
	c := &http.Client{CheckRedirect: SameOriginRedirect}
	rq, _ := http.NewRequest(http.MethodGet, redirector.URL, nil)
	rq.Header.Set("X-Api-Key", "secret")
	resp, err := c.Do(rq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status %d, want the 302 handed back", resp.StatusCode)
	}
	if leaked.Load() {
		t.Fatal("the API key header reached the redirect target")
	}
}
