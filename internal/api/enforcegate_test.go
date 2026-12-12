// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/leaserails"
)

// stageCIDR adds a deny CIDR directly (not through a denyset) and fails the test
// if it is not accepted.
func stageCIDR(t *testing.T, h http.Handler, cidr, dir string) {
	t.Helper()
	if code, out := dsCall(h, "POST", "/api/v1/ebpf/cidr", map[string]string{"cidr": cidr, "direction": dir}, nil); code != 200 {
		t.Fatalf("stage %s: %d %v", cidr, code, out)
	}
}

func setMode(h http.Handler, body map[string]any) (int, map[string]any) {
	return dsCall(h, "PUT", "/api/v1/ebpf/mode?lease=5m", body, nil)
}

func trip(out map[string]any) string {
	c, _ := out["code"].(string)
	return c
}

// With no rail configured the gate does nothing: a catch-all can still be
// staged and enforced, exactly as before the gate existed.
func TestEnforceGateOffByDefault(t *testing.T) {
	s, h := dsServer(t, leaserails.Config{})
	stageCIDR(t, h, "0.0.0.0/0", "egress")
	if code, out := setMode(h, map[string]any{"mode": "enforce"}); code != 200 {
		t.Fatalf("rails off must not gate enforce: %d %v", code, out)
	}
	if s.store.Config().Mode != "enforce" {
		t.Fatal("mode did not change")
	}
}

// A directly staged catch-all is refused when the break-glass rail is on, the
// mode stays observe, and the refusal is recorded.
func TestEnforceGateRefusesStagedCatchAll(t *testing.T) {
	t.Setenv("NETRA_PROTECTED_DESTINATIONS", "")
	s, h := dsServer(t, leaserails.Config{BreakGlass: true})
	stageCIDR(t, h, "0.0.0.0/0", "egress")
	code, out := setMode(h, map[string]any{"mode": "enforce"})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("want 422, got %d %v", code, out)
	}
	if got := trip(out); got != leaserails.CodeCatchAll {
		t.Fatalf("code = %q, body %v", got, out)
	}
	if s.store.Config().Mode == "enforce" {
		t.Fatal("enforcement started despite the refusal")
	}
	var rejected bool
	for _, e := range s.store.LeaseHistory(enforceOwner, time.Time{}, 20) {
		if e.Action == "reject" {
			rejected = true
		}
	}
	if !rejected {
		t.Fatal("refusal missing from the lease timeline")
	}
}

// A valid break-glass justification lets it through and is audited; a short
// one is refused with its own code.
func TestEnforceGateBreakGlass(t *testing.T) {
	t.Setenv("NETRA_PROTECTED_DESTINATIONS", "")
	s, h := dsServer(t, leaserails.Config{BreakGlass: true})
	stageCIDR(t, h, "::/0", "egress")

	code, out := setMode(h, map[string]any{"mode": "enforce", "breakGlass": "short"})
	if code != http.StatusUnprocessableEntity || trip(out) != leaserails.CodeBreakGlass {
		t.Fatalf("a short justification must be refused: %d %v", code, out)
	}
	if code, out = setMode(h, map[string]any{"mode": "enforce", "breakGlass": "INC-4411 isolating the compromised subnet"}); code != 200 {
		t.Fatalf("valid break-glass must pass: %d %v", code, out)
	}
	var audited bool
	for _, e := range s.store.Audit(50) {
		if e.Action == "ebpf.enforce.breakglass" {
			audited = true
		}
	}
	if !audited {
		t.Fatal("break-glass use was not audited")
	}
}

// The breadth rail is hard: break-glass cannot waive it, and counting uses the
// staged rules, not only denyset leases.
func TestEnforceGateBreadthIsNotWaivable(t *testing.T) {
	t.Setenv("NETRA_PROTECTED_DESTINATIONS", "")
	_, h := dsServer(t, leaserails.Config{MaxBreadthV4: 256, BreakGlass: true})
	stageCIDR(t, h, "10.0.0.0/23", "egress") // 512 addresses
	code, out := setMode(h, map[string]any{"mode": "enforce", "breakGlass": "INC-4411 containing the spread"})
	if code != http.StatusUnprocessableEntity || trip(out) != leaserails.CodeMaxBreadth {
		t.Fatalf("want a hard breadth refusal, got %d %v", code, out)
	}
}

// A narrow rule under the same rails starts enforcement normally, and going
// back to observe is never gated.
func TestEnforceGateAllowsNarrowRulesAndObserve(t *testing.T) {
	t.Setenv("NETRA_PROTECTED_DESTINATIONS", "")
	s, h := dsServer(t, leaserails.Config{MaxBreadthV4: 256, BreakGlass: true})
	stageCIDR(t, h, "203.0.113.0/24", "egress") // 256 addresses, at the limit
	if code, out := setMode(h, map[string]any{"mode": "enforce"}); code != 200 {
		t.Fatalf("a /24 at the limit must pass: %d %v", code, out)
	}
	stageCIDR(t, h, "0.0.0.0/0", "egress")
	if code, out := setMode(h, map[string]any{"mode": "observe"}); code != 200 {
		t.Fatalf("observe must never be gated: %d %v", code, out)
	}
	if s.store.Config().Mode != "observe" {
		t.Fatal("mode did not return to observe")
	}
}

// A staged rule that reaches a protected destination needs break-glass.
func TestEnforceGateProtectedDestination(t *testing.T) {
	t.Setenv("NETRA_PROTECTED_DESTINATIONS", "198.51.100.0/24")
	_, h := dsServer(t, leaserails.Config{BreakGlass: true})
	stageCIDR(t, h, "198.51.100.0/24", "egress")
	code, out := setMode(h, map[string]any{"mode": "enforce"})
	if code != http.StatusUnprocessableEntity || trip(out) != leaserails.CodeProtected {
		t.Fatalf("want the protected rail, got %d %v", code, out)
	}
}
