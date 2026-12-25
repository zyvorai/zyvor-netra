// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/cgroupmeta"
	"github.com/zyvorai/netra/internal/models"
)

// scopedAgent has a fake datapath and one scanned cgroup, id 7.
func scopedAgent(f *fakeMaps) *Agent {
	return &Agent{
		mapSrc: f.src, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		cgroupCache: map[uint64]cgroupmeta.Identity{7: {CgroupID: 7}}, lastCgroupScan: time.Now(), cgroupScanEvery: time.Hour,
		workloadByCgroup: map[uint64]models.WorkloadIdentity{7: {CgroupID: 7}},
	}
}

var onCgroup7 = models.EBPFWorkloadScope{CgroupID: 7}

// Switching to selected scope must fill the set before the kernel starts
// consulting it, or nothing is enforced while the writes run.
func TestSelectedScopeFilledBeforeSwitch(t *testing.T) {
	f := newFakeMaps()
	f.get("enforced_cgroups").data[uint64(99)] = uint8(1)
	a := scopedAgent(f)
	f.after = func(op string) {
		if op == "put scope_config 0" && !f.get("enforced_cgroups").has(uint64(7)) {
			t.Error("scope switched to selected before cgroup 7 was in the set")
		}
	}
	cfg := models.EBPFFastPathConfig{ScopeMode: "selected", WorkloadScopes: []models.EBPFWorkloadScope{onCgroup7}}
	if err := a.applyWorkloadScopes(cfg); err != nil {
		t.Fatal(err)
	}
	m := f.get("enforced_cgroups")
	if f.get("scope_config").data[uint32(0)] != uint32(1) || !m.has(uint64(7)) || m.has(uint64(99)) {
		t.Fatalf("scope = %v set = %v", f.get("scope_config").data, m.data)
	}
}

// A node told to enforce only selected workloads must not start enforcing when
// it cannot resolve them: the kernel's scope would still be "all".
func TestEnforceNotEnabledBeforeScopeApplied(t *testing.T) {
	f := newFakeMaps()
	a := scopedAgent(f)
	a.cgroupCache, a.cgroupPath = nil, filepath.Join(t.TempDir(), "missing")
	cfg := models.EBPFFastPathConfig{Revision: 1, Mode: "enforce", EnforceUntil: &testLease, ScopeMode: "selected", WorkloadScopes: []models.EBPFWorkloadScope{onCgroup7}}
	if err := a.applyConfigAndScopes(cfg); err == nil {
		t.Fatal("expected the cgroup scan to fail")
	}
	if got := f.get("config_map").data[uint32(0)]; got == uint32(1) {
		t.Fatal("enforce was switched on with the workload scope unapplied")
	}
}

func defaultDenyConfig(until time.Time) models.EBPFFastPathConfig {
	return models.EBPFFastPathConfig{
		NetPolV2Enabled:     true,
		NetPolRules:         []models.NetPolRule{{Selector: onCgroup7, PeerIPv4: "10.0.0.1", Port: 53, Protocol: "UDP", Direction: "egress", Action: "allow"}},
		NetPolDefaultDenies: []models.NetPolDefaultDeny{{Selector: onCgroup7, EnabledUntil: &until}},
	}
}

// The default-deny lease holds on the node: the posture is lifted when it runs
// out even if the controller can never be asked again.
func TestDefaultDenyLeaseExpiresLocally(t *testing.T) {
	f := newFakeMaps()
	a := scopedAgent(f)
	until := time.Now().Add(time.Hour)
	if err := a.applyNetPolV2(defaultDenyConfig(until)); err != nil {
		t.Fatal(err)
	}
	posture := f.get("netpol_default4")
	a.expireDefaultDeny(until.Add(-time.Second))
	if !posture.has(uint64(7)) {
		t.Fatal("posture lifted before its lease ended")
	}
	until = time.Now().Add(-time.Millisecond)
	a.netpolCfg.NetPolDefaultDenies[0].EnabledUntil, a.netpolExpires = &until, until
	a.expireDefaultDeny(time.Now())
	if posture.has(uint64(7)) {
		t.Fatal("default-deny outlived its lease")
	}
}

// Ending a default-deny together with its allow rules: the posture goes first,
// so the workload is never default-deny without its exceptions.
func TestDefaultDenyLiftedBeforeItsAllowRules(t *testing.T) {
	f := newFakeMaps()
	a := scopedAgent(f)
	if err := a.applyNetPolV2(defaultDenyConfig(time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	rules, posture := f.get("netpol_rules4"), f.get("netpol_default4")
	f.after = func(op string) {
		if posture.has(uint64(7)) && len(rules.data) == 0 {
			t.Errorf("default-deny without its allow rule after %q", op)
		}
	}
	if err := a.applyNetPolV2(models.EBPFFastPathConfig{NetPolV2Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if len(rules.data) != 0 || len(posture.data) != 0 {
		t.Fatalf("not cleared: rules=%v posture=%v", rules.data, posture.data)
	}
}

// A full rules map takes a changed rule set; writing before deleting used to
// fail on every sync, leaving the old rules in force for good.
func TestNetPolRulesReplacedWhenMapFull(t *testing.T) {
	f := newFakeMaps()
	rules := f.get("netpol_rules4")
	rules.cap = 1
	rules.data[netpolPeerKey{CgroupID: 1}] = uint8(1)
	a := scopedAgent(f)
	if err := a.applyNetPolV2(defaultDenyConfig(time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if rules.has(netpolPeerKey{CgroupID: 1}) || len(rules.data) != 1 {
		t.Fatalf("rules = %v", rules.data)
	}
}

// Pinned maps still hold the previous run's switches. All of them go off before
// the first sync, not only the global mode.
func TestResetEnforcementClearsEverySwitch(t *testing.T) {
	f := newFakeMaps()
	for _, n := range []string{"config_map", "netpol_enabled", "netpol_v2_enabled"} {
		f.get(n).data[uint32(0)] = uint32(1)
	}
	f.get("conn_rate_limits").data[uint64(7)] = uint32(1)
	f.get("shield_cfg")
	a := scopedAgent(f)
	if err := a.resetEnforcement(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"config_map", "netpol_enabled", "netpol_v2_enabled"} {
		if got := f.get(n).data[uint32(0)]; got != uint32(0) {
			t.Errorf("%s = %v", n, got)
		}
	}
	if len(f.get("conn_rate_limits").data) != 0 {
		t.Error("connection rate caps survived")
	}
	if !f.get("shield_cfg").has(uint32(0)) {
		t.Error("shield config not reset")
	}
}
