// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/leaserails"
)

// Rails used to run only when enforcement started, so a rule added afterwards
// took effect unchecked.
func TestRailsApplyToRulesAddedWhileEnforcing(t *testing.T) {
	t.Setenv("NETRA_PROTECTED_DESTINATIONS", "203.0.113.10/32")
	t.Setenv("NETRA_LEASE_BREAK_GLASS_REQUIRED", "true")

	for _, tc := range []struct{ name, path, body string }{
		{"catch-all CIDR", "/api/v1/ebpf/cidr", `{"cidr":"0.0.0.0/0","direction":"egress"}`},
		{"catch-all IPv6 CIDR", "/api/v1/ebpf/cidr", `{"cidr":"::/0","direction":"ingress"}`},
		{"protected address", "/api/v1/ebpf/deny", `{"ip":"203.0.113.10"}`},
		{"protected address, ingress", "/api/v1/ebpf/deny", `{"ip":"203.0.113.10","direction":"ingress"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, s := guardServer(t)
			before := s.store.Config()
			rr := guardDo(h, "POST", tc.path, tc.body, "")
			if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "rule not added") {
				t.Fatalf("status %d: %s", rr.Code, rr.Body)
			}
			after := s.store.Config()
			if after.Revision != before.Revision || len(after.BlockedCIDRs)+len(after.BlockedIPv4)+len(after.BlockedIngressIPv4) != 0 {
				t.Fatalf("refused rule was staged: %+v", after)
			}
			if rr := guardDo(h, "POST", tc.path, tc.body, "short"); rr.Code == http.StatusOK {
				t.Fatalf("an invalid justification was accepted: %s", rr.Body)
			}
			if rr := guardDo(h, "POST", tc.path, tc.body, "INC-4411 containment"); rr.Code != http.StatusOK {
				t.Fatalf("break-glass refused: %d %s", rr.Code, rr.Body)
			}
			var audited bool
			for _, e := range s.store.Audit(50) {
				audited = audited || e.Action == "ebpf.enforce.breakglass"
			}
			if !audited {
				t.Fatal("break-glass was not audited")
			}
		})
	}
}

func TestRailsCoverImportAndRuleEdit(t *testing.T) {
	t.Setenv("NETRA_PROTECTED_DESTINATIONS", "")
	t.Setenv("NETRA_LEASE_BREAK_GLASS_REQUIRED", "true")
	h, s := guardServer(t)

	rr := guardDo(h, "POST", "/api/v1/ebpf/deny/import", `{"entries":[{"type":"cidr","value":"0.0.0.0/0"},{"type":"ip","value":"198.51.100.7"}]}`, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body)
	}
	cfg := s.store.Config()
	if len(cfg.BlockedCIDRs) != 0 || len(cfg.BlockedIPv4) != 1 {
		t.Fatalf("import staged the wrong rules: %+v", cfg)
	}

	if rr := guardDo(h, "POST", "/api/v1/ebpf/cidr", `{"cidr":"198.51.100.0/24"}`, ""); rr.Code != http.StatusOK {
		t.Fatalf("a narrow rule was refused: %d %s", rr.Code, rr.Body)
	}
	var id string
	for _, r := range s.store.ListRules() {
		if r.Type == "cidr" {
			id = r.ID
		}
	}
	rr = guardDo(h, "PATCH", "/api/v1/ebpf/rules/"+id, `{"cidr":"0.0.0.0/0","direction":"egress"}`, "")
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("widening a rule to everything: %d %s", rr.Code, rr.Body)
	}
	if got := s.store.Config().BlockedCIDRs; len(got) != 1 || got[0].CIDR != "198.51.100.0/24" {
		t.Fatalf("refused edit changed the rule: %+v", got)
	}
}

func TestRailsLeaveObserveModeAndUnconfiguredControllersAlone(t *testing.T) {
	t.Setenv("NETRA_PROTECTED_DESTINATIONS", "")
	for _, tc := range []struct {
		name, required, mode string
	}{{"observe", "true", "observe"}, {"no rails", "", "enforce"}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NETRA_LEASE_BREAK_GLASS_REQUIRED", tc.required)
			h, s := guardServer(t)
			if tc.mode == "observe" {
				if _, err := s.store.SetMode("observe", 0, "t"); err != nil {
					t.Fatal(err)
				}
			}
			if rr := guardDo(h, "POST", "/api/v1/ebpf/cidr", `{"cidr":"0.0.0.0/0"}`, ""); rr.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rr.Code, rr.Body)
			}
		})
	}
}

func guardDo(h http.Handler, method, path, body, breakGlass string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer k")
	req.Header.Set("Content-Type", "application/json")
	if breakGlass != "" {
		req.Header.Set(breakGlassHeader, breakGlass)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

// guardServer is a controller with the rails read from the environment and
// enforcement already running.
func guardServer(t *testing.T) (http.Handler, *Server) {
	t.Helper()
	s, h := dsServer(t, leaserails.Config{})
	s.initLeaseRails()
	if _, err := s.store.SetMode("enforce", 15*time.Minute, "t"); err != nil {
		t.Fatal(err)
	}
	return h, s
}
