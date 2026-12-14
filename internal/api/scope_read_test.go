// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/zyvorai/netra/internal/capture"
	"github.com/zyvorai/netra/internal/flowlog"
	"github.com/zyvorai/netra/internal/kube"
	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/oidcauth"
)

// newScopeEnv has one operator per scope dimension, a scope that matches this
// controller, and an unscoped operator.
func newScopeEnv(t *testing.T) *authEnv {
	t.Helper()
	t.Setenv("NETRA_CLUSTER_NAME", "home")
	t.Setenv("NETRA_CLUSTER_TENANT", "acme")
	t.Setenv("NETRA_CILIUM_ENABLED", "true")
	e := newAuthEnv(t, false)
	op := oidcauth.RoleOperator
	addServiceCred(t, e, "team-a", op, []string{"team-a"}, nil, nil)
	addServiceCred(t, e, "home-cluster", op, nil, []string{"home"}, nil)
	addServiceCred(t, e, "acme-tenant", op, nil, nil, []string{"acme"})
	addServiceCred(t, e, "other-cluster", op, nil, []string{"elsewhere"}, nil)
	addServiceCred(t, e, "other-tenant", op, nil, nil, []string{"globex"})
	addServiceCred(t, e, "fleet", op, nil, nil, nil)
	return e
}

// recordingKube serves two namespaces and remembers every path it was asked for.
func recordingKube(t *testing.T, e *authEnv) func() []string {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		item := func(ns string) string { return `{"metadata":{"name":"p-` + ns + `","namespace":"` + ns + `"}}` }
		switch {
		case r.Method == http.MethodPatch:
			body, _ := io.ReadAll(r.Body)
			_, _ = w.Write(body)
		case r.URL.Path == "/api/v1/pods" || r.URL.Path == "/apis/kubevirt.io/v1/virtualmachineinstances":
			_, _ = io.WriteString(w, `{"items":[`+item("team-a")+`,`+item("team-b")+`]}`)
		case strings.HasSuffix(r.URL.Path, "/ciliumnetworkpolicies"):
			_, _ = io.WriteString(w, `{"items":[]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	e.srv.kube = kube.NewForTesting(srv.URL, srv.Client())
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := seen
		seen = nil
		return out
	}
}

var scopedKeys = []string{"team-a", "home-cluster", "acme-tenant", "other-cluster", "other-tenant"}

func TestScopedCredentialsCannotReadCaptureArtifacts(t *testing.T) {
	e := newScopeEnv(t)
	dir := t.TempDir()
	for name, body := range map[string]string{"a1.pcap": "packet-bytes", "a1.context.json": `{"node":"n1"}`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store, err := capture.NewArtifactStore(dir, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.WithArtifacts(store)
	for _, path := range []string{"/api/v1/capture/artifacts/a1", "/api/v1/capture/artifacts/a1/context"} {
		for _, key := range scopedKeys {
			rec := e.do("GET", path, key, "", nil)
			if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "packet-bytes") {
				t.Errorf("%s: GET %s answered %d, want 403", key, path, rec.Code)
			}
		}
		if rec := e.do("GET", path, "fleet", "", nil); rec.Code != http.StatusOK {
			t.Errorf("unscoped operator: GET %s answered %d %s", path, rec.Code, rec.Body)
		}
	}
}

func TestScopedCredentialsCannotWatchCaptureStream(t *testing.T) {
	e := newScopeEnv(t)
	srv := httptest.NewServer(e.h)
	t.Cleanup(srv.Close)
	target := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/vms/n1/capture/ws"
	dial := func(key string) (int, error) {
		conn, resp, err := websocket.DefaultDialer.Dial(target, http.Header{"Authorization": {"Bearer " + key}})
		if conn != nil {
			_ = conn.Close()
		}
		if resp == nil {
			return 0, err
		}
		return resp.StatusCode, err
	}
	for _, key := range scopedKeys {
		if code, _ := dial(key); code != http.StatusForbidden {
			t.Errorf("%s: capture stream answered %d, want 403", key, code)
		}
	}
	if code, err := dial("fleet"); code != http.StatusSwitchingProtocols {
		t.Fatalf("unscoped operator: %d %v", code, err)
	}
}

func TestPolicyPlanStaysInScope(t *testing.T) {
	e := newScopeEnv(t)
	asked := recordingKube(t, e)
	manifest := func(ns string) string {
		meta := `"name":"a"`
		if ns != "" {
			meta += `,"namespace":"` + ns + `"`
		}
		return `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{` + meta + `},"spec":{"endpointSelector":{"matchLabels":{"app":"a"}},"egress":[{"toCIDR":["10.0.0.0/24"]}]}}`
	}
	for _, c := range []struct{ key, ns string }{
		{"team-a", "team-b"}, {"team-a", ""}, {"other-cluster", "team-a"}, {"other-tenant", "team-a"},
	} {
		rec := e.do("POST", "/api/v1/policies/plan", c.key, manifest(c.ns), nil)
		if got := asked(); rec.Code != http.StatusForbidden || len(got) != 0 {
			t.Errorf("%s planning in %q: %d, kube asked %v", c.key, c.ns, rec.Code, got)
		}
	}
	for _, c := range []struct{ key, ns string }{
		{"team-a", "team-a"}, {"home-cluster", "team-b"}, {"acme-tenant", ""}, {"fleet", "team-b"},
	} {
		if rec := e.do("POST", "/api/v1/policies/plan", c.key, manifest(c.ns), nil); rec.Code != http.StatusOK {
			t.Errorf("%s planning in %q: %d %s", c.key, c.ns, rec.Code, rec.Body)
		}
	}
}

func TestInvestigateConnectionStaysInScope(t *testing.T) {
	e := newScopeEnv(t)
	now := time.Now().UTC()
	e.srv.store.Report(models.AgentReport{
		Node: "n1", ObservedAt: now,
		DNSHealth: []models.DNSHealthStat{{Name: "secret.team-b.example", Namespace: "team-b", Queries: 4, Failures: 4}},
		Netlink: &models.NetlinkReport{Available: true, Epoch: 1, Sequence: 1, Cursor: 1,
			Events: []models.NetlinkEvent{{Epoch: 1, Sequence: 1, ObservedAt: now.Add(-time.Second), Kind: "link", Action: "new", Interface: "eth9"}}},
	})
	e.srv.store.SetCapture(models.CaptureSpec{Node: "n1"}, "test")
	e.srv.store.ClearCapture("n1", "test", "manual")

	const path = "/api/v1/investigate/connection"
	for _, c := range []struct{ key, query string }{
		{"team-a", ""}, {"team-a", "?namespace=team-b"}, {"team-a", "?namespace=%20"},
		{"other-cluster", "?namespace=team-a"}, {"other-tenant", "?namespace=team-a"}, {"other-tenant", ""},
	} {
		for _, method := range []string{"GET", "POST"} {
			if rec := e.do(method, path+c.query, c.key, "", nil); rec.Code != http.StatusForbidden {
				t.Errorf("%s: %s %q answered %d, want 403", c.key, method, c.query, rec.Code)
			}
		}
	}
	if rec := e.do("POST", path, "team-a", `{"pod":"api"}`, nil); rec.Code != http.StatusForbidden {
		t.Errorf("body without namespace answered %d", rec.Code)
	}
	if rec := e.do("POST", path+"?namespace=team-a", "team-a", `{"namespace":"team-b"}`, nil); rec.Code != http.StatusForbidden {
		t.Errorf("body namespace outside scope answered %d", rec.Code)
	}

	sources := func(key, query string) map[string]bool {
		t.Helper()
		rec := e.do("GET", path+query, key, "", nil)
		var out struct{ Events []struct{ Source string } }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("%s %q: %d %s", key, query, rec.Code, rec.Body)
		}
		got := map[string]bool{}
		for _, ev := range out.Events {
			got[ev.Source] = true
		}
		return got
	}
	for _, key := range []string{"fleet", "home-cluster", "acme-tenant"} {
		got := sources(key, "")
		for _, want := range []string{"dns", "netlink", "capture"} {
			if !got[want] {
				t.Errorf("%s: no %s evidence: %v", key, want, got)
			}
		}
	}
	got := sources("team-a", "?"+url.Values{"namespace": {"team-a"}}.Encode())
	for _, source := range []string{"dns", "netlink", "capture", "path", "drop-info"} {
		if got[source] {
			t.Errorf("namespace-scoped answer carries node-wide %s evidence", source)
		}
	}
}

func TestNamespacedKubeReadsStayInScope(t *testing.T) {
	e := newScopeEnv(t)
	asked := recordingKube(t, e)
	for _, path := range []string{
		"/api/v1/policies?namespace=team-b",
		"/api/v1/policies", // defaults to the "default" namespace
		"/api/v1/pods?namespace=team-b",
		"/api/v1/vms?namespace=team-b",
		"/api/v1/workloads/pod/team-b/api",
		"/api/v1/policies/history",
		"/api/v1/policies/history?namespace=team-b",
		"/api/v1/policies/history/export",
	} {
		rec := e.do("GET", path, "team-a", "", nil)
		if got := asked(); rec.Code != http.StatusForbidden || len(got) != 0 {
			t.Errorf("%s: %d, kube asked %v", path, rec.Code, got)
		}
	}
	for _, path := range []string{"/api/v1/pods", "/api/v1/vms"} {
		rec := e.do("GET", path, "team-a", "", nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "p-team-a") || strings.Contains(rec.Body.String(), "team-b") {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
		// Lockdown state is looked up only for the namespaces returned.
		for _, p := range asked() {
			if strings.Contains(p, "namespaces/team-b/ciliumnetworkpolicies") {
				t.Errorf("%s read outside scope: %s", path, p)
			}
		}
		if rec = e.do("GET", path, "fleet", "", nil); !strings.Contains(rec.Body.String(), "p-team-b") {
			t.Errorf("unscoped %s: %d %s", path, rec.Code, rec.Body)
		}
		asked() // the fleet-wide read may touch every namespace
	}
	for _, path := range []string{"/api/v1/policies?namespace=team-a", "/api/v1/policies/history?namespace=team-a"} {
		if rec := e.do("GET", path, "team-a", "", nil); rec.Code != http.StatusOK {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}
	for _, path := range []string{"/api/v1/policies?namespace=team-a", "/api/v1/pods", "/api/v1/policies/history/export"} {
		if rec := e.do("GET", path, "other-cluster", "", nil); rec.Code != http.StatusForbidden {
			t.Errorf("other cluster %s: %d", path, rec.Code)
		}
	}
}

func TestFlowAndBlockExportsStayInScope(t *testing.T) {
	e := newScopeEnv(t)
	e.srv.store.Report(models.AgentReport{
		Node: "n1", ObservedAt: time.Now().UTC(),
		Stats: []models.DestinationStat{
			{DestinationIP: "192.0.2.1", Port: 80, Protocol: "TCP", Packets: 1, Namespace: "team-a"},
			{DestinationIP: "198.51.100.2", Port: 80, Protocol: "TCP", Packets: 1, Namespace: "team-b"},
		},
		Events: []models.FastPathEvent{
			{DestinationIP: "192.0.2.1", Action: "blocked", Namespace: "team-a"},
			{DestinationIP: "198.51.100.2", Action: "blocked", Namespace: "team-b"},
		},
	})
	for _, path := range []string{"/api/v1/export/flows", "/api/v1/export/blocks"} {
		body := e.do("GET", path, "team-a", "", nil).Body.String()
		if !strings.Contains(body, "192.0.2.1") || strings.Contains(body, "198.51.100.2") {
			t.Errorf("scoped %s: %s", path, body)
		}
		if body = e.do("GET", path, "fleet", "", nil).Body.String(); !strings.Contains(body, "198.51.100.2") {
			t.Errorf("unscoped %s: %s", path, body)
		}
		for _, key := range []string{"other-cluster", "other-tenant"} {
			if rec := e.do("GET", path, key, "", nil); rec.Code != http.StatusForbidden {
				t.Errorf("%s %s: %d", key, path, rec.Code)
			}
		}
	}
}

// Peers are queried with their own API key, so their answer must be narrowed to
// the caller's scope here.
func TestFleetFlowHistoryStaysInScope(t *testing.T) {
	e := newScopeEnv(t)
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, flowlog.Result{Matched: 2, Records: []flowlog.Record{
			{Namespace: "team-a", Peer: "192.0.2.1"}, {Namespace: "team-b", Peer: "198.51.100.2"},
		}})
	}))
	t.Cleanup(peer.Close)
	t.Setenv("NETRA_FLEET_PEERS", "edge|"+peer.URL+"|k")
	const path = "/api/v1/fleet/flows/history"
	rec := e.do("GET", path, "team-a", "", nil)
	if body := rec.Body.String(); rec.Code != http.StatusOK || !strings.Contains(body, "192.0.2.1") || strings.Contains(body, "198.51.100.2") {
		t.Errorf("namespace scope: %d %s", rec.Code, body)
	}
	if rec = e.do("GET", path+"?namespace=team-b", "team-a", "", nil); rec.Code != http.StatusForbidden {
		t.Errorf("namespace outside scope: %d", rec.Code)
	}
	if rec = e.do("GET", path, "fleet", "", nil); !strings.Contains(rec.Body.String(), "198.51.100.2") {
		t.Errorf("unscoped: %d %s", rec.Code, rec.Body)
	}
	// A cluster scope that names only the peer gets no local records.
	now := time.Now().UTC().Add(-time.Minute)
	for i := range 2 {
		e.srv.store.Report(models.AgentReport{Node: "n1", ObservedAt: now.Add(time.Duration(i) * time.Second),
			Stats: []models.DestinationStat{{DestinationIP: "203.0.113.9", Port: 80, Protocol: "TCP", Packets: uint64(10 * (i + 1)), Namespace: "team-a"}}})
	}
	addServiceCred(t, e, "edge-only", oidcauth.RoleViewer, nil, []string{"edge"}, nil)
	if body := e.do("GET", path, "edge-only", "", nil).Body.String(); strings.Contains(body, "203.0.113.9") || !strings.Contains(body, "198.51.100.2") {
		t.Errorf("peer-only cluster scope: %s", body)
	}
	if body := e.do("GET", path, "home-cluster", "", nil).Body.String(); !strings.Contains(body, "203.0.113.9") || strings.Contains(body, "198.51.100.2") {
		t.Errorf("local-only cluster scope: %s", body)
	}
}

// A namespace-scoped answer must not name nodes: the stale-agent and
// sensor-availability notes of the confidence scorecard list every node.
func TestInvestigateConnectionScopedAnswerNamesNoNodes(t *testing.T) {
	e := newScopeEnv(t)
	e.srv.store.Report(models.AgentReport{Node: "secret-node-7", ObservedAt: time.Now().UTC().Add(-time.Hour)})
	for _, key := range []string{"team-a", "fleet"} {
		rec := e.do("GET", "/api/v1/investigate/connection?namespace=team-a", key, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", key, rec.Code, rec.Body)
		}
		leaks := strings.Contains(rec.Body.String(), "secret-node-7")
		if key == "team-a" && leaks {
			t.Errorf("namespace-scoped answer names a node: %s", rec.Body)
		}
		if key == "fleet" && !leaks {
			t.Errorf("unscoped answer lost its stale-agent note (test setup): %s", rec.Body)
		}
	}
}

// A namespace-scoped caller's row limit applies to the rows it may see, not to
// the unfiltered newest rows.
func TestScopedFlowHistoryLimitAppliesAfterScope(t *testing.T) {
	e := newScopeEnv(t)
	base := time.Now().UTC().Add(-time.Minute)
	for i := range 2 {
		e.srv.store.Report(models.AgentReport{Node: "n1", ObservedAt: base.Add(time.Duration(i) * time.Second),
			Stats: []models.DestinationStat{{DestinationIP: "192.0.2.1", Port: 80, Protocol: "TCP", Packets: uint64(10 * (i + 1)), Namespace: "team-a"}}})
	}
	for i := range 2 {
		var stats []models.DestinationStat
		for j := range 5 {
			stats = append(stats, models.DestinationStat{DestinationIP: "198.51.100." + string(rune('1'+j)), Port: 80, Protocol: "TCP", Packets: uint64(10 * (i + 1)), Namespace: "team-b"})
		}
		e.srv.store.Report(models.AgentReport{Node: "n1", ObservedAt: base.Add(10*time.Second + time.Duration(i)*time.Second), Stats: stats})
	}
	rec := e.do("GET", "/api/v1/flows/history?limit=3", "team-a", "", nil)
	var res flowlog.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Records) == 0 {
		t.Fatalf("scoped caller got no rows although it has some: %s", rec.Body)
	}
	for _, r := range res.Records {
		if r.Namespace != "team-a" {
			t.Fatalf("leaked %+v", r)
		}
	}
}
