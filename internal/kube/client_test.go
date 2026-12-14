package kube

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestExtractIdentity(t *testing.T) {
	ns, n, err := ExtractIdentity([]byte(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"eg"}}`))
	if err != nil || ns != "default" || n != "eg" {
		t.Fatalf("%s %s %v", ns, n, err)
	}
}

func TestPreparePolicyForApplyRemovesServerFields(t *testing.T) {
	in := []byte(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"eg","namespace":"ns","resourceVersion":"12","uid":"u","labels":{"team":"net"}},"spec":{"endpointSelector":{"matchLabels":{"app":"a"}}},"status":{"nodes":[]}}`)
	out, err := PreparePolicyForApply(in)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	meta := doc["metadata"].(map[string]any)
	if _, ok := meta["resourceVersion"]; ok {
		t.Fatal("resourceVersion was not removed")
	}
	if _, ok := doc["status"]; ok {
		t.Fatal("status was not removed")
	}
	if meta["labels"].(map[string]any)["team"] != "net" {
		t.Fatal("labels should be preserved")
	}
}

func TestListWorkloads(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/v1/pods") {
			t.Fatalf("path=%s", r.URL.Path)
		}
		if got := r.URL.Query().Get("fieldSelector"); got != "spec.nodeName=node-a,"+activePodsSelector {
			t.Fatalf("selector=%q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"metadata":{"uid":"u1","name":"api-1","namespace":"payments","labels":{"app":"api"},"ownerReferences":[{"kind":"ReplicaSet","name":"api-7d9","controller":true}]},"spec":{"nodeName":"node-a"}}]}`))
	}))
	defer srv.Close()
	c := &Client{base: srv.URL, http: srv.Client()}
	items, err := c.ListWorkloads(context.Background(), "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Namespace != "payments" || items[0].WorkloadKind != "ReplicaSet" || items[0].Labels["app"] != "api" {
		t.Fatalf("items=%#v", items)
	}
}

func TestBearerTokenReReadAfterRotation(t *testing.T) {
	dir := t.TempDir()
	tokFile := dir + "/token"
	if err := os.WriteFile(tokFile, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var seen string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("Authorization")
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c := NewForTesting(srv.URL, srv.Client())
	c.tokenFile = tokFile
	c.tokenTTL = 0 // re-read on every request
	if _, err := c.ListPolicies(context.Background(), "ns"); err != nil {
		t.Fatal(err)
	}
	if seen != "Bearer old" {
		t.Fatalf("got %q", seen)
	}
	if err := os.WriteFile(tokFile, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListPolicies(context.Background(), "ns"); err != nil {
		t.Fatal(err)
	}
	if seen != "Bearer new" {
		t.Fatalf("token not re-read after rotation: %q", seen)
	}
}

func TestExtractIdentityRejectsDotSegments(t *testing.T) {
	for _, m := range []string{
		`{"kind":"CiliumNetworkPolicy","metadata":{"name":"x","namespace":".."}}`,
		`{"kind":"CiliumNetworkPolicy","metadata":{"name":"x","namespace":"."}}`,
		`{"kind":"CiliumNetworkPolicy","metadata":{"name":"..","namespace":"ns"}}`,
		`{"kind":"CiliumNetworkPolicy","metadata":{"name":".","namespace":"ns"}}`,
	} {
		if ns, n, err := ExtractIdentity([]byte(m)); err == nil {
			t.Errorf("accepted %s -> %q/%q", m, ns, n)
		}
	}
}

func TestListWorkloadsEscapesNodeInFieldSelector(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query().Get("fieldSelector")
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer srv.Close()
	c := &Client{base: srv.URL, http: srv.Client()}
	if _, err := c.ListWorkloads(context.Background(), `a,spec.hostNetwork=true\x`); err != nil {
		t.Fatal(err)
	}
	want := `spec.nodeName=a\,spec.hostNetwork\=true\\x,` + activePodsSelector
	if got != want {
		t.Fatalf("selector=%q want %q", got, want)
	}
}
