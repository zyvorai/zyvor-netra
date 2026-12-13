// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/kube"
	"github.com/zyvorai/netra/internal/store"
)

const detailPodJSON = `{"metadata":{"name":"web-1","namespace":"app","labels":{"app":"web"}},
 "spec":{"nodeName":"n1","containers":[{"name":"main"}]},
 "status":{"phase":"Running","podIP":"10.0.0.5"}}`

// detailEnv serves one pod from a fake Kubernetes API whose Cilium policy
// endpoints answer policyStatus, as an install without Cilium RBAC does.
func detailEnv(t *testing.T, cilium string, policyStatus int) (http.Handler, *int) {
	t.Helper()
	t.Setenv("NETRA_API_KEY", testAPIKey)
	t.Setenv("NETRA_AGENT_KEY", "agent-key")
	t.Setenv("NETRA_CILIUM_ENABLED", cilium)
	policyCalls := 0
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "ciliumnetworkpolicies"):
			policyCalls++
			if policyStatus == 200 {
				io.WriteString(w, `{"items":[]}`)
				return
			}
			http.Error(w, `{"kind":"Status","reason":"Forbidden","code":403}`, policyStatus)
		case strings.HasSuffix(r.URL.Path, "/pods/web-1"):
			io.WriteString(w, detailPodJSON)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)
	s := New(slog.New(slog.NewTextHandler(io.Discard, nil)), kube.NewForTesting(fake.URL, fake.Client()), nil, store.New())
	return s.Handler(), &policyCalls
}

func getDetail(t *testing.T, h http.Handler) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/v1/workloads/pod/app/web-1", nil)
	req.Header.Set("Authorization", "Bearer "+testAPIKey)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// Without Cilium the policy lookup is refused. That used to turn the whole
// detail panel into a 502 carrying the raw Kubernetes error.
func TestWorkloadDetailWithoutCiliumStillShowsThePod(t *testing.T) {
	h, calls := detailEnv(t, "", http.StatusForbidden)
	code, d := getDetail(t, h)
	if code != 200 {
		t.Fatalf("status %d: %v", code, d)
	}
	if d["name"] != "web-1" || d["node"] != "n1" || d["podIP"] != "10.0.0.5" || d["phase"] != "Running" {
		t.Fatalf("pod details missing: %v", d)
	}
	if pol, ok := d["policies"].([]any); !ok || len(pol) != 0 {
		t.Fatalf("policies must be an empty list, got %#v", d["policies"])
	}
	if note, _ := d["policyNote"].(string); !strings.Contains(note, "Cilium integration is off") {
		t.Fatalf("policyNote: %q", note)
	}
	if *calls != 0 {
		t.Fatalf("the Cilium API was asked %d times although the integration is off", *calls)
	}
}

func TestWorkloadDetailWithCiliumOnSurvivesAPolicyListFailure(t *testing.T) {
	h, calls := detailEnv(t, "true", http.StatusForbidden)
	code, d := getDetail(t, h)
	if code != 200 || d["name"] != "web-1" {
		t.Fatalf("status %d: %v", code, d)
	}
	if note, _ := d["policyNote"].(string); !strings.Contains(note, "could not be listed") {
		t.Fatalf("policyNote: %q", note)
	}
	if *calls == 0 {
		t.Fatal("with Cilium on the policies must be requested")
	}
	if strings.Contains(string(mustJSON(d)), "Forbidden") {
		t.Fatalf("the raw Kubernetes error leaked into the response: %v", d)
	}
}

func TestWorkloadDetailWithCiliumOnListsPolicies(t *testing.T) {
	h, _ := detailEnv(t, "true", http.StatusOK)
	code, d := getDetail(t, h)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	if _, has := d["policyNote"]; has {
		t.Fatalf("no note expected when policies listed: %v", d["policyNote"])
	}
	if pol, ok := d["policies"].([]any); !ok || len(pol) != 0 {
		t.Fatalf("policies: %#v", d["policies"])
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
