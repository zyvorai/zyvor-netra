// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A controller (or something in front of it) that streams a huge body must not
// be read whole into memory and handed to the model.
func TestResponseBodyIsBounded(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("a", maxResponseBytes+4096)))
	}))
	defer ts.Close()
	c := testClient(t, ts)
	res := callTool(t, c, false, "netra_capture_context", map[string]any{"id": 1})
	if len(res.Content[0].Text) > maxResponseBytes+4096 {
		t.Fatalf("unbounded result: %d bytes", len(res.Content[0].Text))
	}
	if !res.IsError {
		t.Fatalf("oversize response should be an error, got %.80s", res.Content[0].Text)
	}
}
