// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
	"github.com/zyvorai/netra/internal/oidcauth"
	"github.com/zyvorai/netra/internal/store"
)

// An OIDC caller's token has an expiry. whoami says when the session it opens
// must end, and static keys, which have none, report nothing.
func TestWhoamiReportsTheTokenExpiryOfAnOIDCCallerOnly(t *testing.T) {
	e := newAuthEnv(t, true)
	exp := time.Now().Add(20 * time.Minute).Truncate(time.Second)
	tok := e.idp.token(t, func(c jwt.MapClaims) { c["exp"] = exp.Unix(); c["roles"] = []string{"admin"} })
	rec := e.do("GET", "/api/v1/whoami", tok, "", nil)
	if rec.Code != 200 {
		t.Fatalf("whoami: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	raw, _ := out["expiresAt"].(string)
	got, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		t.Fatalf("expiresAt = %q: %v", raw, err)
	}
	// The verifier accepts a token for its clock-skew leeway past exp, so a session may last that long and no longer.
	if got.Before(exp) || got.After(exp.Add(2*time.Minute)) {
		t.Fatalf("expiresAt = %s, want exp %s plus the skew leeway", got, exp)
	}

	rec = e.do("GET", "/api/v1/whoami", testAPIKey, "", nil)
	out = map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if _, has := out["expiresAt"]; has {
		t.Fatalf("a static key reported an expiry: %v", out["expiresAt"])
	}
}

func requestWithPrincipal(p principal) *http.Request {
	r := httptest.NewRequest("GET", "/x", nil)
	return r.WithContext(withPrincipal(context.Background(), p))
}

func TestSessionIsClosedWhenTheTokenExpires(t *testing.T) {
	s := &Server{}
	var closed atomic.Int32
	r := requestWithPrincipal(principal{kind: "oidc", role: oidcauth.RoleAdmin, expires: time.Now().Add(40 * time.Millisecond)})
	stop := s.closeAtTokenExpiry(r, func() { closed.Add(1) })
	defer stop()
	if closed.Load() != 0 {
		t.Fatal("closed before the token expired")
	}
	deadline := time.Now().Add(2 * time.Second)
	for closed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if closed.Load() != 1 {
		t.Fatalf("session was not closed at token expiry (closed %d times)", closed.Load())
	}
}

func TestSessionOfAStaticKeyIsNeverClosedByExpiry(t *testing.T) {
	s := &Server{}
	var closed atomic.Int32
	stop := s.closeAtTokenExpiry(requestWithPrincipal(principal{kind: "apikey", role: oidcauth.RoleAdmin}), func() { closed.Add(1) })
	defer stop()
	time.Sleep(60 * time.Millisecond)
	if closed.Load() != 0 {
		t.Fatal("a session with no expiry was closed")
	}
	// A request that carries no principal at all (an open development server) is the same.
	stop2 := s.closeAtTokenExpiry(httptest.NewRequest("GET", "/x", nil), func() { closed.Add(1) })
	defer stop2()
	time.Sleep(20 * time.Millisecond)
	if closed.Load() != 0 {
		t.Fatal("a request without a principal was closed")
	}
}

func TestStoppingTheWatchdogPreventsTheClose(t *testing.T) {
	s := &Server{}
	var closed atomic.Int32
	r := requestWithPrincipal(principal{kind: "oidc", expires: time.Now().Add(40 * time.Millisecond)})
	stop := s.closeAtTokenExpiry(r, func() { closed.Add(1) })
	stop() // the session ended first
	time.Sleep(120 * time.Millisecond)
	if closed.Load() != 0 {
		t.Fatal("close ran after the session had already ended")
	}
}

// End to end on a real websocket: the capture viewer opened with a token that is
// about to expire is closed by the server with a "token expired" close frame,
// while the same view opened with the static key stays open.
func TestCaptureViewerClosesWhenTheOIDCTokenExpires(t *testing.T) {
	t.Setenv("NETRA_API_KEY", testAPIKey)
	t.Setenv("NETRA_AGENT_KEY", "agent-key")
	t.Setenv("NETRA_WORKLOAD_CONSOLE", "true")
	idp := newIDP(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(log, nil, nil, store.New())
	v, err := oidcauth.New(oidcauth.Config{Issuer: idp.URL, Audience: testAud, AllowInsecureHTTP: true, Logger: log, ClockSkew: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	srv.WithOIDC(v)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/vms/n1/capture/ws"

	dial := func(bearer string) *websocket.Conn {
		t.Helper()
		c, resp, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": {"Bearer " + bearer}})
		if err != nil {
			code := 0
			if resp != nil {
				code = resp.StatusCode
			}
			t.Fatalf("dial: %v (HTTP %d)", err, code)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}

	tok := idp.token(t, func(c jwt.MapClaims) {
		c["exp"] = time.Now().Add(1 * time.Second).Unix()
		c["roles"] = []string{"operator"}
	})
	expiring := dial(tok)
	static := dial(testAPIKey)

	_ = expiring.SetReadDeadline(time.Now().Add(4 * time.Second))
	_, _, err = expiring.ReadMessage()
	var ce *websocket.CloseError
	if !errors.As(err, &ce) {
		t.Fatalf("expiring session: read returned %v, want a close frame", err)
	}
	if ce.Code != websocket.ClosePolicyViolation || !strings.Contains(ce.Text, "expired") {
		t.Fatalf("close = %d %q, want 1008 and a token-expired reason", ce.Code, ce.Text)
	}

	// The static-key session must still be open: a read just times out.
	_ = static.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_, _, err = static.ReadMessage()
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("static-key session: read returned %v, want it to stay open (timeout)", err)
	}
}
