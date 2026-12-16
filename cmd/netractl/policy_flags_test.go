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

// The same rule for gitops resync and archive import: a flag the command does
// not know stops it, so a typo cannot silently change what it does.
func TestPolicyGitopsResyncAndArchiveImportRefuseAnUnknownFlag(t *testing.T) {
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
		{"policy", "gitops", "resync", file, "--confirm-risks", "high"},
		{"policy", "gitops", "resync", file, "--confirm-risk"},
		{"policy", "archive", "import", file, "--mod", "replace"},
		{"policy", "archive", "import", file, "--mode"},
		{"policy", "archive", "import", file, "replace"},
	} {
		withArgs(t, args...)
		if err := policy(); err == nil {
			t.Errorf("%s: want an error", strings.Join(args, " "))
		}
	}
	if calls != 0 {
		t.Fatalf("%d requests reached the server", calls)
	}
	for _, args := range [][]string{
		{"policy", "gitops", "resync", file, "--confirm-risk", "high"},
		{"policy", "archive", "import", file, "--mode", "merge"},
		{"policy", "archive", "import", file},
	} {
		withArgs(t, args...)
		if err := policy(); err != nil {
			t.Errorf("%s: %v", strings.Join(args, " "), err)
		}
	}
	if calls != 3 {
		t.Fatalf("valid invocations sent %d requests, want 3", calls)
	}
}

func TestPolicyListNamespace(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
		err  bool
	}{
		{nil, "default", false},
		{[]string{"prod"}, "prod", false},
		{[]string{"--namespace", "prod"}, "prod", false},
		{[]string{"--namespace"}, "", true},
		{[]string{"--namespace", ""}, "", true},
		{[]string{"--namespace", "--all"}, "", true},
		{[]string{"--bogus"}, "", true},
	} {
		got, err := policyListNamespace(c.in)
		if (err != nil) != c.err || got != c.want {
			t.Errorf("policyListNamespace(%q) = %q, %v; want %q, err=%v", c.in, got, err, c.want, c.err)
		}
	}
}
