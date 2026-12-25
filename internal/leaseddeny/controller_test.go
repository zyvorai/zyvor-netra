// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package leaseddeny

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/api"
	"github.com/zyvorai/netra/internal/denyset"
	"github.com/zyvorai/netra/internal/kube"
	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/store"
)

// fakeCluster keeps objects the way an API server would: status goes through
// JSON, and a patch for another UID is refused.
type fakeCluster struct {
	items   map[string]*kube.LeasedDeny
	listErr error
	patches int
}

func (f *fakeCluster) ListLeasedDenies(context.Context) ([]kube.LeasedDeny, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []kube.LeasedDeny
	for _, it := range f.items {
		b, _ := json.Marshal(it)
		var c kube.LeasedDeny
		if err := json.Unmarshal(b, &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (f *fakeCluster) PatchLeasedDenyStatus(_ context.Context, name, uid string, st kube.LeasedDenyStatus) error {
	it := f.items[name]
	if it == nil || it.Metadata.UID != uid {
		return errors.New("conflict")
	}
	f.patches++
	it.Status = st
	return nil
}

func (f *fakeCluster) add(name, uid string, created time.Time, spec kube.LeasedDenySpec) {
	it := &kube.LeasedDeny{Spec: spec}
	it.Metadata.Name, it.Metadata.UID, it.Metadata.Generation, it.Metadata.CreationTimestamp = name, uid, 1, created
	f.items[name] = it
}

type env struct {
	t     *testing.T
	f     *fakeCluster
	st    *store.Store
	c     *Controller
	now   time.Time
	state string
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func newEnv(t *testing.T, vars ...string) *env {
	for i := 0; i+1 < len(vars); i += 2 {
		t.Setenv(vars[i], vars[i+1])
	}
	e := &env{t: t, f: &fakeCluster{items: map[string]*kube.LeasedDeny{}}, state: filepath.Join(t.TempDir(), "state.json"), now: time.Now().UTC().Truncate(time.Second)}
	e.open(e.state)
	t.Cleanup(func() { _ = e.st.Close() })
	return e
}

func (e *env) open(path string) {
	st, err := store.Open(path)
	if err != nil {
		e.t.Fatal(err)
	}
	e.st = st
	e.c = &Controller{Log: quiet, Cluster: e.f, Store: st, Granter: api.New(quiet, nil, nil, st), Now: func() time.Time { return e.now }}
}

func (e *env) run() {
	e.t.Helper()
	if err := e.c.Reconcile(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) cidrs() []string {
	var out []string
	for _, r := range e.st.Config().BlockedCIDRs {
		out = append(out, r.CIDR)
	}
	return out
}

func (e *env) want(name, phase, reason string) kube.LeasedDenyStatus {
	e.t.Helper()
	st := e.f.items[name].Status
	r := condition(st, "Ready")
	if r == nil || st.Phase != phase || r.Reason != reason {
		e.t.Fatalf("%s: phase=%s condition=%+v, want %s/%s", name, st.Phase, r, phase, reason)
	}
	return st
}

func (e *env) audits(action string) int {
	n := 0
	for _, a := range e.st.Audit(1000) {
		if a.Action == action {
			n++
		}
	}
	return n
}

func spec(ttl string, cidr ...string) kube.LeasedDenySpec {
	s := kube.LeasedDenySpec{TTL: ttl}
	for _, c := range cidr {
		s.Rules = append(s.Rules, kube.LeasedDenyRule{CIDR: c, Direction: "egress"})
	}
	return s
}

func TestGrantExpireNeverRenew(t *testing.T) {
	e := newEnv(t)
	e.f.add("a", "u1", e.now.Add(-10*time.Minute), spec("30m", "203.0.113.0/24"))
	e.run()
	st := e.want("a", PhaseActive, "Active")
	if len(e.cidrs()) != 1 || st.ActiveRules != 1 || st.Mode != "observe" || st.GrantedAt == nil {
		t.Fatalf("not granted: %v %+v", e.cidrs(), st)
	}
	// The window is counted from creation, not from when it was applied.
	leases := e.st.DenyLeases("")
	if len(leases) != 1 || !leases[0].ExpiresAt.Equal(e.now.Add(20*time.Minute)) || leases[0].Owner != "crd:a/u1" {
		t.Fatalf("lease: %+v", leases)
	}
	n := e.f.patches
	e.run()
	if e.f.patches != n {
		t.Fatal("an unchanged status was written again")
	}
	e.now = e.now.Add(21 * time.Minute)
	for range 3 {
		e.run()
		e.want("a", PhaseExpired, "Expired")
		if len(e.cidrs()) != 0 {
			t.Fatalf("rule survived or came back: %v", e.cidrs())
		}
	}
	// Wiping status (a restore, a GitOps replace) grants nothing.
	e.f.items["a"].Status = kube.LeasedDenyStatus{}
	e.run()
	e.want("a", PhaseExpired, "Expired")
	if e.audits("ebpf.denyset.lease.create") != 1 {
		t.Fatalf("created %d times", e.audits("ebpf.denyset.lease.create"))
	}
}

func TestOldResourceIsNeverApplied(t *testing.T) {
	e := newEnv(t)
	e.f.add("old", "u", e.now.Add(-time.Hour), spec("30m", "203.0.113.0/24"))
	e.run()
	e.want("old", PhaseExpired, "Expired")
	if len(e.cidrs()) != 0 || e.audits("ebpf.denyset.lease.create") != 0 {
		t.Fatal("applied an expired resource")
	}
}

func TestDeleteRemovesRulesAndListFailureDoesNot(t *testing.T) {
	e := newEnv(t)
	e.f.add("a", "u1", e.now, spec("30m", "203.0.113.0/24"))
	e.f.add("b", "u2", e.now, spec("30m", "198.51.100.0/24"))
	e.run()
	e.f.listErr = errors.New("forbidden")
	if e.c.Reconcile(context.Background()) == nil || len(e.cidrs()) != 2 {
		t.Fatal("a failed list must change nothing")
	}
	e.f.listErr = nil
	delete(e.f.items, "a")
	e.run()
	if got := e.cidrs(); len(got) != 1 || got[0] != "198.51.100.0/24" {
		t.Fatalf("rules: %v", got)
	}
	// Deleted while the controller was down, then restarted.
	delete(e.f.items, "b")
	_ = e.st.Close()
	e.open(e.state)
	e.run()
	if len(e.cidrs()) != 0 || len(e.st.DeclaredOwners(ownerPrefix)) != 0 {
		t.Fatalf("rules=%v owners=%v", e.cidrs(), e.st.DeclaredOwners(ownerPrefix))
	}
}

func TestOperatorRemovalAndLostStateAreNotUndone(t *testing.T) {
	e := newEnv(t)
	e.f.add("a", "u1", e.now, spec("30m", "203.0.113.0/24", "198.51.100.0/24"))
	e.run()
	if _, err := e.st.DelCIDR(models.EBPFCIDRRule{CIDR: "198.51.100.0/24", Direction: "egress"}, "ops"); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.want("a", PhaseActive, "PartiallyRevoked")
	if _, err := e.st.DelCIDR(models.EBPFCIDRRule{CIDR: "203.0.113.0/24", Direction: "egress"}, "ops"); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.want("a", PhaseRevoked, "LeaseRevoked")
	// The grant record survives a restart.
	_ = e.st.Close()
	e.open(e.state)
	e.run()
	e.want("a", PhaseRevoked, "LeaseRevoked")
	// Even with the state file gone, the status stops a second grant.
	_ = e.st.Close()
	e.open(filepath.Join(t.TempDir(), "fresh.json"))
	e.run()
	e.want("a", PhaseRevoked, "LeaseLost")
	if len(e.cidrs()) != 0 {
		t.Fatalf("re-added: %v", e.cidrs())
	}
}

func TestSpecChangeRevokes(t *testing.T) {
	e := newEnv(t)
	e.f.add("a", "u1", e.now, spec("5m", "203.0.113.0/24"))
	e.run()
	e.f.items["a"].Spec.TTL, e.f.items["a"].Metadata.Generation = "24h", 2
	e.run()
	e.want("a", PhaseInvalid, "SpecChanged")
	if len(e.cidrs()) != 0 {
		t.Fatal("edited resource kept its rules")
	}
}

func TestConflictsAreAllOrNothing(t *testing.T) {
	e := newEnv(t)
	if _, err := e.st.AddCIDR(models.EBPFCIDRRule{CIDR: "203.0.113.0/24", Direction: "egress"}, "ops"); err != nil {
		t.Fatal(err)
	}
	e.f.add("a", "u1", e.now, spec("30m", "203.0.113.0/24", "198.51.100.0/24"))
	e.run()
	e.want("a", PhasePending, "RuleConflict")
	delete(e.f.items, "a")
	e.run()
	if got := e.cidrs(); len(got) != 1 || got[0] != "203.0.113.0/24" {
		t.Fatalf("an unowned rule was touched or a partial apply happened: %v", got)
	}
}

func TestDenysetFileCannotOwnCRDLeases(t *testing.T) {
	_, errs := denyset.Parse([]byte("netra-denyset/1\nname: crd:a/u1\nlease: 1h\n"))
	if len(errs) == 0 {
		t.Fatal("a denyset file could claim a LeasedDeny owner")
	}
}

func TestRailsAndBreakGlass(t *testing.T) {
	e := newEnv(t, "NETRA_LEASE_BREAK_GLASS_REQUIRED", "true", "NETRA_LEASE_MAX_DURATION", "1h", "NETRA_PROTECTED_DESTINATIONS", "")
	e.f.add("all", "u1", e.now, spec("30m", "0.0.0.0/0"))
	e.f.add("long", "u2", e.now, spec("2h", "198.51.100.0/24"))
	for range 3 {
		e.run()
	}
	// The catch-all may also need the risk confirmation first.
	e.f.items["all"].Spec.ConfirmRisk = "critical"
	for range 3 {
		e.run()
	}
	e.want("all", PhasePending, "lease_rail_catch_all")
	e.want("long", PhasePending, "lease_rail_max_duration")
	if len(e.cidrs()) != 0 {
		t.Fatalf("rails bypassed: %v", e.cidrs())
	}
	if n := e.audits("ebpf.denyset.rail.reject"); n != 2 {
		t.Fatalf("a retried refusal must be recorded once per resource, got %d", n)
	}
	e.f.items["all"].Spec.BreakGlassReason = "INC-4411 isolating the pool"
	e.run()
	e.want("all", PhasePending, "BreakGlassNotAllowed")
	e.c.AllowBreakGlass = true
	e.run()
	e.want("all", PhaseActive, "Active")
	if e.audits("ebpf.denyset.breakglass") != 1 {
		t.Fatal("break-glass was not audited")
	}
	for _, a := range e.st.Audit(1000) {
		if a.Action == "ebpf.denyset.breakglass" && (a.Actor != "crd:all" || a.Target != "crd:all/u1" || a.Details["reason"] != "INC-4411 isolating the pool") {
			t.Fatalf("audit: %+v", a)
		}
	}
}

func TestProtectedDestinationNeedsConfirm(t *testing.T) {
	e := newEnv(t, "NETRA_PROTECTED_DESTINATIONS", "203.0.113.10")
	e.f.add("a", "u1", e.now, spec("30m", "203.0.113.0/24"))
	e.run()
	e.want("a", PhasePending, "RiskConfirmationRequired")
	if len(e.cidrs()) != 0 {
		t.Fatal("applied without confirmation")
	}
}

func TestInvalidSpecs(t *testing.T) {
	for name, s := range map[string]kube.LeasedDenySpec{
		"no ttl":    {Rules: []kube.LeasedDenyRule{{CIDR: "203.0.113.0/24", Direction: "egress"}}},
		"ttl long":  spec("48h", "203.0.113.0/24"),
		"ttl short": spec("10s", "203.0.113.0/24"),
		"no rules":  {TTL: "5m"},
		"two kinds": {TTL: "5m", Rules: []kube.LeasedDenyRule{{CIDR: "203.0.113.0/24", IP: "203.0.113.1", Direction: "egress"}}},
		"injection": spec("5m", "203.0.113.0/24 egress\ndeny cidr 0.0.0.0/0"),
		"comment":   spec("5m", "203.0.113.0/24#"),
		"option":    {TTL: "5m", Rules: []kube.LeasedDenyRule{{CIDR: "203.0.113.0/24", Direction: "lease=24h"}}},
		"no proto":  {TTL: "5m", Rules: []kube.LeasedDenyRule{{Port: 22, Direction: "egress"}}},
	} {
		if _, err := parse(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, err := parse(spec("5m", "203.0.113.0/24", "nope"))
	if err == nil || !strings.HasPrefix(err.Error(), "spec.rules[1]") {
		t.Errorf("error should name the rule: %v", err)
	}
}
