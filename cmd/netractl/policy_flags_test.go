// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A mistyped safety flag used to be ignored, so `--dryrun` ran the real thing.
func TestPolicyRollbackAndApplyRefuseAnUnknownFlag(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	useTestServer(t, srv.URL)
	file := filepath.Join(t.TempDir(), "p.yaml")
	if err := os.WriteFile(file, []byte("kind: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"policy", "rollback", "prod", "web", "3", "--dryrun"},
		{"policy", "rollback", "prod", "web", "3", "--dry-run", "extra"},
		{"policy", "rollback", "prod", "web", "3", "--confirm-risk"},
		{"policy", "apply", file, "--dryrun"},
		{"policy", "apply", file, "--confirm-risk"},
	} {
		withArgs(t, args...)
		err := policy()
		if err == nil {
			t.Errorf("%s: want an error", strings.Join(args, " "))
		}
	}
	if calls != 0 {
		t.Fatalf("%d requests reached the server", calls)
	}
	withArgs(t, "policy", "rollback", "prod", "web", "3", "--dry-run")
	if err := policy(); err != nil || calls != 1 {
		t.Fatalf("valid dry-run: err=%v calls=%d", err, calls)
	}
}
