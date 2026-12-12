// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/zyvorai/netra/internal/kube"
	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/store"
)

// consoleEnv is the real handler with the workload console on, in front of a
// fake Kubernetes API that streams two log lines and refuses exec and VNC.
type consoleEnv struct {
	t     *testing.T
	st    *store.Store
	h     http.Handler
	kubeR *int // requests that reached the fake Kubernetes API
}

func newConsoleEnv(t *testing.T, consoleOn bool, withKube bool, st *store.Store) *consoleEnv {
	t.Helper()
	t.Setenv("NETRA_API_KEY", testAPIKey)
	t.Setenv("NETRA_AGENT_KEY", "agent-key")
	t.Setenv("NETRA_CHATOPS_API_KEY", "")
	if consoleOn {
		t.Setenv("NETRA_WORKLOAD_CONSOLE", "true")
	} else {
		t.Setenv("NETRA_WORKLOAD_CONSOLE", "")
	}
	n := 0
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if strings.HasSuffix(r.URL.Path, "/log") {
			io.WriteString(w, "first line\nsecond line\n")
			return
		}
		http.Error(w, "exec not available in this test", http.StatusInternalServerError)
	}))
	t.Cleanup(fake.Close)
	var k *kube.Client
	if withKube {
		k = kube.NewForTesting(fake.URL, fake.Client())
	}
	if st == nil {
		st = store.New()
	}
	s := New(slog.New(slog.NewTextHandler(io.Discard, nil)), k, nil, st)
	return &consoleEnv{t: t, st: st, h: s.Handler(), kubeR: &n}
}

func (e *consoleEnv) get(path, bearer string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func consoleEvents(st *store.Store) []models.AuditEvent {
	var out []models.AuditEvent
	for _, ev := range st.Audit(100) {
		if strings.HasPrefix(ev.Action, "console.") {
			out = append(out, ev)
		}
	}
	return out
}

func waitForConsoleEvents(t *testing.T, st *store.Store, n int) []models.AuditEvent {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ev := consoleEvents(st); len(ev) >= n {
			return ev
		}
	}
	t.Fatalf("wanted %d console audit events, have %+v", n, consoleEvents(st))
	return nil
}

func TestPodLogsAreAudited(t *testing.T) {
	e := newConsoleEnv(t, true, true, nil)
	rec := e.get("/api/v1/pods/shop/web-1/logs?container=app&tailLines=5&follow=false", testAPIKey, map[string]string{"X-Netra-Actor": "alice"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "first line") {
		t.Fatalf("logs: %d %q", rec.Code, rec.Body.String())
	}
	ev := consoleEvents(e.st)
	if len(ev) != 2 {
		t.Fatalf("events = %+v, want open and close", ev)
	}
	open, closed := ev[0], ev[1]
	// Audit returns newest first or oldest first depending on the store; normalise.
	if open.Action != "console.logs.open" {
		open, closed = closed, open
	}
	if open.Action != "console.logs.open" || closed.Action != "console.logs.close" {
		t.Fatalf("actions = %q, %q", open.Action, closed.Action)
	}
	if open.Actor != "alice" || open.Target != "shop/web-1" {
		t.Fatalf("open = %+v", open)
	}
	if open.Details["container"] != "app" || open.Details["follow"] != false || open.Details["tailLines"] != 5 {
		t.Fatalf("details = %+v", open.Details)
	}
	if _, ok := closed.Details["seconds"]; !ok || closed.Target != "shop/web-1" {
		t.Fatalf("close = %+v", closed)
	}
}

// A shell session is recorded as it is opened even if the cluster then refuses
// it, and the record keeps the program and the argument count but never the
// arguments, which can hold a secret typed into a one-liner.
func TestPodExecIsAuditedWithoutItsArguments(t *testing.T) {
	st := store.New()
	e := newConsoleEnv(t, true, true, st)
	srv := httptest.NewServer(e.h)
	defer srv.Close()

	u, _ := url.Parse("ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/pods/shop/web-1/exec")
	q := url.Values{}
	q.Set("container", "app")
	q.Set("command", "curl -H Authorization:Bearer-SECRET-TOKEN https://example.internal")
	u.RawQuery = q.Encode()
	hdr := http.Header{"Authorization": {"Bearer " + testAPIKey}, "X-Netra-Actor": {"bob"}}
	conn, resp, err := websocket.DefaultDialer.Dial(u.String(), hdr)
	if err != nil {
		t.Fatalf("dial: %v (%v)", err, resp)
	}
	_, msg, _ := conn.ReadMessage() // the exec error the proxy writes when the cluster refuses
	conn.Close()
	if !strings.Contains(string(msg), "exec error") {
		t.Fatalf("browser got %q, want the exec error", msg)
	}

	ev := waitForConsoleEvents(t, st, 2)
	raw, _ := json.Marshal(ev)
	if strings.Contains(string(raw), "SECRET-TOKEN") || strings.Contains(string(raw), "example.internal") {
		t.Fatalf("the audit record carries the command's arguments: %s", raw)
	}
	var open models.AuditEvent
	for _, x := range ev {
		if x.Action == "console.exec.open" {
			open = x
		}
	}
	if open.Actor != "bob" || open.Target != "shop/web-1" || open.Details["program"] != "curl" || open.Details["container"] != "app" {
		t.Fatalf("open = %+v", open)
	}
	if n, _ := open.Details["args"].(int); n != 3 {
		t.Fatalf("args = %v, want 3", open.Details["args"])
	}
}

func TestVMConsoleIsAudited(t *testing.T) {
	st := store.New()
	e := newConsoleEnv(t, true, true, st)
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/vms/shop/vm-1/vnc"
	conn, _, err := websocket.DefaultDialer.Dial(u, http.Header{"Authorization": {"Bearer " + testAPIKey}})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = conn.ReadMessage()
	conn.Close()
	ev := waitForConsoleEvents(t, st, 2)
	found := false
	for _, x := range ev {
		if x.Action == "console.vnc.open" && x.Target == "shop/vm-1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no console.vnc.open event in %+v", ev)
	}
}

// Nothing is opened, or recorded as opened, for a caller who is refused.
func TestConsoleRefusalsLeaveNoOpenEventAndReachNoCluster(t *testing.T) {
	cases := []struct {
		name      string
		consoleOn bool
		withKube  bool
		token     string
		want      int
	}{
		{"no credential", true, true, "", 401},
		{"wrong credential", true, true, "nope", 401},
		{"console off", false, true, testAPIKey, 404},
		{"no Kubernetes client", true, false, testAPIKey, 502},
	}
	for _, c := range cases {
		e := newConsoleEnv(t, c.consoleOn, c.withKube, nil)
		rec := e.get("/api/v1/pods/shop/web-1/logs", c.token, nil)
		if rec.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, rec.Code, c.want)
		}
		if ev := consoleEvents(e.st); len(ev) != 0 {
			t.Errorf("%s: recorded %+v", c.name, ev)
		}
		if *e.kubeR != 0 {
			t.Errorf("%s: reached the cluster %d times", c.name, *e.kubeR)
		}
	}
}

// If the audit event cannot be written the console is not opened: no
// unrecorded shell into a workload.
func TestConsoleIsRefusedWhenTheAuditLogCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state", "netra.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := newConsoleEnv(t, true, true, st)
	if err := os.RemoveAll(filepath.Join(dir, "state")); err != nil { // persistence now fails
		t.Fatal(err)
	}
	rec := e.get("/api/v1/pods/shop/web-1/logs", testAPIKey, nil)
	if rec.Code != 503 || !strings.Contains(rec.Body.String(), "audit log") {
		t.Fatalf("%d %q, want 503 naming the audit log", rec.Code, rec.Body.String())
	}
	if *e.kubeR != 0 {
		t.Fatalf("the cluster was contacted %d times although the access could not be recorded", *e.kubeR)
	}
}
