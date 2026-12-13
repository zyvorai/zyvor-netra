// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Reading the digest resource is a passive read, but the digest endpoint moves
// a shared "last fingerprint" slot unless asked to peek, so a client that only
// looked would change what the next on-call poll reports as changed.
func TestDigestResourceDoesNotAdvanceTheSharedFingerprint(t *testing.T) {
	var query string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		_, _ = w.Write([]byte(`{}`))
	}))
	defer ts.Close()
	srv, err := buildServer(testClient(t, ts), false)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": map[string]any{"uri": "netra://ai/digest"}})
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), bytes.NewReader(append(req, '\n')), &out); err != nil {
		t.Fatal(err)
	}
	if query != "peek=1" {
		t.Fatalf("digest resource requested with query %q, want peek=1", query)
	}
}
