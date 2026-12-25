// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestPolicyFileSkipsFlagValues(t *testing.T) {
	got, err := policyFile([]string{"--confirm-risk", "high", "p.yaml"})
	if err != nil || got != "p.yaml" {
		t.Fatalf("policyFile = %q, %v; want p.yaml", got, err)
	}
	got, err = policyFile([]string{"--dry-run", "p.yaml"})
	if err != nil || got != "p.yaml" {
		t.Fatalf("policyFile = %q, %v; want p.yaml", got, err)
	}
}

func TestQuarantineValidatesPeersBeforeMutating(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	useTestServer(t, srv.URL)
	err := netpolQuarantine([]string{"--namespace", "prod", "--allow-peer", "10.0.0.1:bad"}, "")
	if err == nil {
		t.Fatal("expected error")
	}
	if n := atomic.LoadInt32(&calls); n != 0 {
		t.Fatalf("%d mutating calls made before peer validation", n)
	}
}
