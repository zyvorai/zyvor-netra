// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

func bodyTestAgent(srv *httptest.Server) *Agent {
	return &Agent{http: &http.Client{Timeout: 30 * time.Second}, server: srv.URL, node: "n"}
}

// A misbehaving or hostile controller must not be able to make the agent
// buffer (and then log) an unbounded error body.
func TestFetchConfigErrorBodyIsBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		chunk := []byte(strings.Repeat("x", 1<<20))
		for i := 0; i < 32; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	_, err := bodyTestAgent(srv).fetchConfig(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
	if len(err.Error()) > 8<<10 {
		t.Fatalf("error text is %d bytes; controller error body is not bounded", len(err.Error()))
	}
}

func TestReportErrorBodyIsBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		chunk := []byte(strings.Repeat("x", 1<<20))
		for i := 0; i < 32; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	err := bodyTestAgent(srv).report(context.Background(), models.AgentReport{})
	if err == nil || len(err.Error()) > 8<<10 {
		t.Fatalf("report error body is not bounded: %v", len(err.Error()))
	}
}

func TestFetchConfigSuccessBodyIsBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"blockedIPv4":[`))
		chunk := []byte(strings.Repeat(`"1.2.3.4",`, 1<<16))
		for i := 0; i < 160; i++ { // ~100 MiB
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
		_, _ = w.Write([]byte(`"1.2.3.4"]}`))
	}))
	defer srv.Close()
	cfg, err := bodyTestAgent(srv).fetchConfig(context.Background())
	if err == nil {
		t.Fatalf("oversized config accepted (%d entries)", len(cfg.BlockedIPv4))
	}
}
