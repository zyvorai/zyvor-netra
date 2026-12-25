// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package kube

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLeasedDenyListAndStatusPatch(t *testing.T) {
	var method, path, ctype, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		method, path, ctype, body = r.Method, r.URL.Path, r.Header.Get("Content-Type"), string(b)
		_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"a","uid":"u","generation":1,"creationTimestamp":"2026-01-02T03:04:05Z"},"spec":{"ttl":"5m"}}]}`)
	}))
	defer srv.Close()
	c := NewForTesting(srv.URL, srv.Client())
	items, err := c.ListLeasedDenies(context.Background())
	if err != nil || len(items) != 1 || items[0].Metadata.CreationTimestamp.IsZero() || items[0].Spec.TTL != "5m" {
		t.Fatalf("list: %+v %v", items, err)
	}
	if method != "GET" || path != "/apis/netra.zyvor.dev/v1alpha1/leaseddenies" {
		t.Fatalf("%s %s", method, path)
	}
	if err := c.PatchLeasedDenyStatus(context.Background(), "a", "u", LeasedDenyStatus{Phase: "Active"}); err != nil {
		t.Fatal(err)
	}
	if method != "PATCH" || !strings.HasSuffix(path, "/leaseddenies/a/status") || ctype != "application/merge-patch+json" || !strings.Contains(body, `"uid":"u"`) {
		t.Fatalf("%s %s %s %s", method, path, ctype, body)
	}
}
