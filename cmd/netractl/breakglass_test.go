// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBreakGlassHeaderOnRuleCommands(t *testing.T) {
	const why = "INC-4411 isolating the subnet"
	var seen []string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("X-Netra-Break-Glass"))
		body = nil
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	useTestServer(t, srv.URL)

	list := filepath.Join(t.TempDir(), "deny.txt")
	if err := os.WriteFile(list, []byte("ip 203.0.113.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for args, want := range map[string]string{
		"deny add 203.0.113.9":                     "POST /api/v1/ebpf/deny",
		"deny import " + list:                      "POST /api/v1/ebpf/deny/import",
		"cidr add 0.0.0.0/0":                       "POST /api/v1/ebpf/cidr",
		"port add TCP 443":                         "POST /api/v1/ebpf/port",
		"uid add 0":                                "POST /api/v1/ebpf/uid",
		"dns add example.com":                      "POST /api/v1/ebpf/dns",
		"sni add example.com":                      "POST /api/v1/ebpf/sni",
		"process add curl":                         "POST /api/v1/ebpf/process",
		"capability add CAP_NET_RAW":               "POST /api/v1/ebpf/capability",
		"rate set 203.0.113.9 10":                  "PUT /api/v1/ebpf/rate",
		"rules patch r1 {}":                        "PATCH /api/v1/ebpf/rules/r1",
		"rules rollback r1 2":                      "POST /api/v1/ebpf/rules/r1/rollback/2",
		"netpol rule add --port 443 --action deny": "POST /api/v1/ebpf/netpol/rules",
		"netpol v2 enable":                         "PUT /api/v1/ebpf/netpol/v2/config",
	} {
		seen = nil
		withArgs(t, append(append([]string{"ebpf"}, strings.Fields(args)...), "--break-glass", why)...)
		if err := ebpf(); err != nil {
			t.Fatalf("%s: %v", args, err)
		}
		if len(seen) != 1 || seen[0] != want+" "+why {
			t.Fatalf("%s: sent %q", args, seen)
		}
	}

	// Ahead of the optional direction, it must not be read as one.
	withArgs(t, "ebpf", "cidr", "add", "0.0.0.0/0", "--break-glass", why, "ingress")
	if err := ebpf(); err != nil {
		t.Fatal(err)
	}
	if body["direction"] != "ingress" {
		t.Fatalf("body = %v", body)
	}

	// Without the flag no header is sent.
	seen = nil
	withArgs(t, "ebpf", "cidr", "add", "10.0.0.0/8")
	if err := ebpf(); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != "POST /api/v1/ebpf/cidr " {
		t.Fatalf("sent %q", seen)
	}

	seen = nil
	if err := intelCmd([]string{"apply", "--break-glass", why}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != "POST /api/v1/intel/apply "+why {
		t.Fatalf("sent %q", seen)
	}
}

func TestBreakGlassRefusedWhereItDoesNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("request sent: %s %s", r.Method, r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	useTestServer(t, srv.URL)
	for _, args := range [][]string{
		{"ebpf", "cidr", "del", "10.0.0.0/8", "--break-glass", "long enough"},
		{"ebpf", "syn-drop", "add", "203.0.113.9", "egress", "--break-glass", "long enough"},
		{"ebpf", "cidr", "add", "10.0.0.0/8", "--break-glass"},
	} {
		withArgs(t, args...)
		if err := ebpf(); err == nil || !strings.Contains(err.Error(), "--break-glass") {
			t.Fatalf("%v: %v", args, err)
		}
	}
}

func TestRefusedRuleSaysHowToBreakGlass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"error":"rule not added","breakGlassRequired":true}`))
	}))
	t.Cleanup(srv.Close)
	useTestServer(t, srv.URL)
	withArgs(t, "ebpf", "cidr", "add", "0.0.0.0/0")
	if err := ebpf(); err == nil || !strings.Contains(err.Error(), `--break-glass "reason"`) {
		t.Fatalf("err = %v", err)
	}
}
