// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"net/http"
	"testing"
	"time"
)

// The session cookie is SameSite=Strict, which keeps other sites out but not a
// page on a sibling host or port of the same site. Such a page can send a
// "simple" cross-origin POST (text/plain body, no preflight) with the cookie,
// and the handlers decode JSON without looking at the content type. A
// state-changing request that is authenticated by the cookie alone must
// therefore come from the console's own origin (or a listed one); a bearer
// token is not ambient, so scripts keep working whatever Origin they send.
func TestCookieSessionRefusesForeignOriginOnStateChange(t *testing.T) {
	e := newAuthEnv(t, false)
	cookie := sessionCookie + "=" + e.srv.mintSession(time.Now().Add(time.Hour))
	const body = `{"name":"CAP_NET_RAW"}`
	const path = "/api/v1/ebpf/capability"
	post := func(hdr map[string]string, bearer string) int {
		h := map[string]string{"Content-Type": "text/plain"}
		for k, v := range hdr {
			h[k] = v
		}
		return e.do("POST", path, bearer, body, h).Code
	}
	for name, hdr := range map[string]map[string]string{
		"sibling origin":      {"Cookie": cookie, "Origin": "https://evil.example.org"},
		"sibling port":        {"Cookie": cookie, "Origin": "http://example.com:9999"},
		"same-site no origin": {"Cookie": cookie, "Sec-Fetch-Site": "same-site"},
		"cross-site":          {"Cookie": cookie, "Sec-Fetch-Site": "cross-site"},
	} {
		if c := post(hdr, ""); c != http.StatusForbidden {
			t.Errorf("%s: got %d, want 403", name, c)
		}
	}
	if got := len(e.srv.store.Config().DeniedCapabilities); got != 0 {
		t.Errorf("a refused request still changed the config (%d capabilities)", got)
	}
	for name, hdr := range map[string]map[string]string{
		"same origin":     {"Cookie": cookie, "Origin": "http://example.com"},
		"same-origin hdr": {"Cookie": cookie, "Sec-Fetch-Site": "same-origin"},
		"no origin":       {"Cookie": cookie},
	} {
		if c := post(hdr, ""); c == http.StatusForbidden || c == http.StatusUnauthorized {
			t.Errorf("%s: got %d, want it to reach the handler", name, c)
		}
	}
	// A bearer token is not ambient authority: another origin may send one.
	if c := post(map[string]string{"Origin": "https://evil.example.org"}, testAPIKey); c == http.StatusForbidden {
		t.Errorf("bearer with a foreign Origin: got %d", c)
	}
	// Reads stay open to the cookie whatever the origin.
	if c := e.do("GET", "/api/v1/whoami", "", "", map[string]string{"Cookie": cookie, "Origin": "https://evil.example.org"}).Code; c != http.StatusOK {
		t.Errorf("GET with a foreign origin: %d", c)
	}
}
