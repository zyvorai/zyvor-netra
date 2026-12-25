// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/hubble"
	"github.com/zyvorai/netra/internal/kube"
	"github.com/zyvorai/netra/internal/store"
)

func gapServer(t *testing.T, st *store.Store, h *hubble.Client) http.Handler {
	t.Helper()
	t.Setenv("NETRA_API_KEY", "k")
	t.Setenv("NETRA_AGENT_KEY", "agent")
	return New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, h, st).Handler()
}

func TestLogoutRevokesTheSessionCookie(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	h := gapServer(t, st, nil)
	login := func() *http.Cookie {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("POST", "/api/v1/session", strings.NewReader(`{"token":"k"}`)))
		if rr.Code != 200 || len(rr.Result().Cookies()) != 1 {
			t.Fatalf("login: %d %s", rr.Code, rr.Body)
		}
		return rr.Result().Cookies()[0]
	}
	use := func(h http.Handler, method, p string, c *http.Cookie) int {
		req := httptest.NewRequest(method, p, nil)
		req.AddCookie(c)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr.Code
	}
	out, other := login(), login()
	if code := use(h, "DELETE", "/api/v1/session", out); code != 200 {
		t.Fatalf("logout: %d", code)
	}
	if code := use(h, "GET", "/api/v1/audit", out); code != http.StatusUnauthorized {
		t.Fatalf("signed-out cookie still works: %d", code)
	}
	if code := use(h, "GET", "/api/v1/audit", other); code != 200 {
		t.Fatalf("another session was ended too: %d", code)
	}
	// A restart or HA failover must not bring the session back.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if code := use(gapServer(t, st, nil), "GET", "/api/v1/audit", out); code != http.StatusUnauthorized {
		t.Fatalf("signed-out cookie works after restart: %d", code)
	}
}

func TestAgentNodeNameIsBounded(t *testing.T) {
	st := store.New()
	h := gapServer(t, st, nil)
	for _, name := range []string{strings.Repeat("a", 254), "a b", "a/b", "a\nb"} {
		body := `{"node":"` + strings.ReplaceAll(name, "\n", `\n`) + `"}`
		req := httptest.NewRequest("POST", "/api/v1/agents/report", strings.NewReader(body))
		req.Header.Set("X-Netra-Agent-Key", "agent")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != 400 || st.HasAgent(name) {
			t.Fatalf("%.20q accepted: %d %s", name, rr.Code, rr.Body)
		}
	}
}

func TestFlowStreamReportsARelayFailure(t *testing.T) {
	t.Setenv("NETRA_HUBBLE_ADDR", "127.0.0.1:1")
	hc, err := hubble.NewFromEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	h := gapServer(t, store.New(), hc)
	req := httptest.NewRequest("GET", "/api/v1/flows/stream", nil)
	req.Header.Set("Authorization", "Bearer k")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if !strings.Contains(rr.Body.String(), "event: error\ndata: {\"error\":") {
		t.Fatalf("stream ended without saying why: %q", rr.Body)
	}
}

// Outside a cluster every agent config poll used to log a workload-inventory
// warning.
func TestAgentConfigPollOutsideKubernetesDoesNotWarn(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	k, err := kube.NewFromEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	if k.InCluster() {
		t.Skip("running inside a cluster")
	}
	t.Setenv("NETRA_API_KEY", "k")
	t.Setenv("NETRA_AGENT_KEY", "agent")
	var logs bytes.Buffer
	h := New(slog.New(slog.NewTextHandler(&logs, nil)), k, nil, store.New()).Handler()
	req := httptest.NewRequest("GET", "/api/v1/ebpf/config?node=host-1", nil)
	req.Header.Set("X-Netra-Agent-Key", "agent")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != 200 || strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("status %d, logs: %s", rr.Code, logs.String())
	}
}
