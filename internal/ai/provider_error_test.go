// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package ai

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRewriteTextNonJSONErrorBodyReportsStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html><body>502 Bad Gateway " + strings.Repeat("x", 5000) + "</body></html>"))
	}))
	defer srv.Close()
	p := &Provider{BaseURL: srv.URL, APIKey: "k", Model: "m", HTTPClient: srv.Client()}
	_, err := p.RewriteText(context.Background(), "s", "u")
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "502") || !strings.Contains(msg, "Bad Gateway") || strings.Contains(msg, "decode") {
		t.Fatalf("error should carry the status and body, got %q", msg)
	}
	if len(msg) > 400 {
		t.Fatalf("body not truncated: %d bytes", len(msg))
	}
}
