// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package automitigate

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/scandetect"
	"github.com/zyvorai/netra/internal/store"
)

func testConfig() Config {
	return Config{
		Enabled: true, Interval: time.Second, ConnRatePerSecond: 5, MaxActionsPerTick: 5,
		UDPPacketDelta: 100000, ShieldUDPPPS: 20000, ShieldSynPPS: 10000,
	}
}

func newEngine(t *testing.T, cfg Config, scan *scandetect.Detector, lease bool) (*Engine, *store.Store) {
	t.Helper()
	st := store.New()
	if lease {
		if _, err := st.SetMode("enforce", 15*time.Minute, "test"); err != nil {
			t.Fatal(err)
		}
	}
	return New(slog.New(slog.NewTextHandler(io.Discard, nil)), st, scan, cfg), st
}

// udpRow is one UDP row of an agent's destination stats.
func udpRow(dst string, srcPort uint16, packets uint64) models.DestinationStat {
	return models.DestinationStat{DestinationIP: dst, SourcePort: srcPort, Protocol: "UDP", Packets: packets}
}

func agents(node string, rows ...models.DestinationStat) func() []models.AgentStatus {
	return func() []models.AgentStatus { return []models.AgentStatus{{Node: node, Stats: rows}} }
}

func blocked(st *store.Store) []string {
	c := st.Config()
	return append(slices.Clone(c.BlockedIPv4), c.BlockedIPv6...)
}

func TestNoActionWithoutEnforceLease(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, false)
	eng.tick(agents("n1", udpRow("10.0.0.9", 1, 1_000_000)))
	eng.tick(agents("n1", udpRow("10.0.0.9", 1, 9_000_000)))
	if got := blocked(st); len(got) != 0 {
		t.Fatalf("blocked %v without an enforce lease", got)
	}
	if st.Config().Shield != nil {
		t.Fatalf("shield changed without an enforce lease: %+v", st.Config().Shield)
	}
	if len(eng.StatusSnapshot().Recent) != 0 {
		t.Fatalf("recorded actions without a lease: %+v", eng.StatusSnapshot().Recent)
	}
}

// The agent reports counters that have been running since its program loaded.
// A destination seen for the first time carries no information about the last
// interval, so a lease starting on a busy node must not block it.
func TestFirstUDPReadingSeedsTheBaselineAndBlocksNothing(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	eng.tick(agents("n1", udpRow("10.96.0.10", 40000, 5_000_000))) // a busy resolver, lifetime total
	if got := blocked(st); len(got) != 0 {
		t.Fatalf("blocked %v on a first reading", got)
	}
	// The next interval adds little, so it still must not be blocked.
	eng.tick(agents("n1", udpRow("10.96.0.10", 40000, 5_000_400)))
	if got := blocked(st); len(got) != 0 {
		t.Fatalf("blocked %v after a quiet interval", got)
	}
}

func TestUDPBurstOverOneIntervalIsBlockedAndShieldTightened(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	eng.tick(agents("n1", udpRow("203.0.113.7", 53, 1_000)))
	eng.tick(agents("n1", udpRow("203.0.113.7", 53, 1_000+250_000)))
	if got := blocked(st); len(got) != 1 || got[0] != "203.0.113.7" {
		t.Fatalf("blocked = %v, want [203.0.113.7]", got)
	}
	sh := st.Config().Shield
	if sh == nil || sh.Mode != "enforce" || !sh.ProtectAll || sh.UDPPPS != 20000 || sh.BurstSeconds != 1 {
		t.Fatalf("shield = %+v, want enforce, protectAll, udpPps 20000, burst 1", sh)
	}
	snap := eng.StatusSnapshot()
	kinds := map[string]bool{}
	for _, a := range snap.Recent {
		kinds[a.Kind] = true
	}
	if !snap.Enabled || !kinds["blocked_ip"] || !kinds["shield"] {
		t.Fatalf("status = %+v, want blocked_ip and shield actions", snap)
	}
	// The cooldown keeps it from acting on the same destination every interval.
	n := len(snap.Recent)
	eng.tick(agents("n1", udpRow("203.0.113.7", 53, 1_000+600_000)))
	if got := len(eng.StatusSnapshot().Recent); got != n {
		t.Fatalf("acted again inside the cooldown: %d -> %d actions", n, got)
	}
}

// Readings taken while no lease is active still advance the baseline, so the
// first tick under a new lease measures one interval, not the lifetime total.
func TestBaselineAdvancesWhileNoLeaseIsActive(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, false)
	eng.tick(agents("n1", udpRow("10.0.0.9", 1, 2_000_000)))
	if _, err := st.SetMode("enforce", 15*time.Minute, "test"); err != nil {
		t.Fatal(err)
	}
	eng.tick(agents("n1", udpRow("10.0.0.9", 1, 2_000_050)))
	if got := blocked(st); len(got) != 0 {
		t.Fatalf("blocked %v, the interval only added 50 packets", got)
	}
	eng.tick(agents("n1", udpRow("10.0.0.9", 1, 2_000_050+150_000)))
	if got := blocked(st); len(got) != 1 {
		t.Fatalf("blocked %v, want the destination blocked after a 150000 burst", got)
	}
}

// The agent reports one row per source port and hook. Rows of one destination
// are summed; compared one by one under a shared key they overwrote each other's
// baseline and a steady destination looked like a burst on every tick.
func TestRowsOfOneDestinationAreSummed(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	rows := func(a, b uint64) func() []models.AgentStatus {
		return agents("n1", udpRow("10.96.0.10", 40001, a), udpRow("10.96.0.10", 40002, b))
	}
	eng.tick(rows(500_000, 100))
	for i := 0; i < 3; i++ {
		eng.tick(rows(500_000+uint64(i)*10, 100+uint64(i)*10))
	}
	if got := blocked(st); len(got) != 0 {
		t.Fatalf("blocked %v for a destination whose counters barely moved", got)
	}
	// A real burst split across two rows is still seen as one.
	eng.tick(rows(500_030+60_000, 130+60_000))
	if got := blocked(st); len(got) != 1 {
		t.Fatalf("blocked %v, want the destination blocked (120000 packets across two rows)", got)
	}
}

// A counter that goes down was reset (an agent restart) or lost a row. Either
// way it says nothing about the last interval.
func TestCounterResetDoesNotBlock(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	eng.tick(agents("n1", udpRow("10.0.0.9", 1, 9_000_000)))
	eng.tick(agents("n1", udpRow("10.0.0.9", 1, 150_000))) // restarted, already above the threshold
	if got := blocked(st); len(got) != 0 {
		t.Fatalf("blocked %v after a counter reset", got)
	}
	eng.tick(agents("n1", udpRow("10.0.0.9", 1, 150_000+200_000)))
	if got := blocked(st); len(got) != 1 {
		t.Fatalf("blocked %v, want a real burst after the reset to be blocked", got)
	}
}

func TestAgentRowsThatDoNotCount(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	stale := func(packets uint64) []models.AgentStatus {
		return []models.AgentStatus{
			{Node: "old", Stale: true, Stats: []models.DestinationStat{udpRow("10.0.0.1", 1, packets)}},
			{Node: "n1", Stats: []models.DestinationStat{
				{DestinationIP: "10.0.0.2", Protocol: "TCP", Packets: packets},
				{DestinationIP: "", Protocol: "UDP", Packets: packets},
				{DestinationIP: "10.0.0.3", Protocol: "udp", Packets: packets}, // case-insensitive
			}},
		}
	}
	eng.tick(func() []models.AgentStatus { return stale(1_000) })
	eng.tick(func() []models.AgentStatus { return stale(1_000_000) })
	got := blocked(st)
	if len(got) != 1 || got[0] != "10.0.0.3" {
		t.Fatalf("blocked %v, want only the lower-case udp row (not a stale agent, TCP, or an empty address)", got)
	}
}

func TestPerTickActionCapGoesToTheLargestBursts(t *testing.T) {
	cfg := testConfig()
	cfg.MaxActionsPerTick = 2
	eng, st := newEngine(t, cfg, nil, true)
	base := agents("n1", udpRow("10.0.0.1", 1, 0), udpRow("10.0.0.2", 1, 0), udpRow("10.0.0.3", 1, 0), udpRow("10.0.0.4", 1, 0))
	eng.tick(base)
	eng.tick(agents("n1",
		udpRow("10.0.0.1", 1, 120_000), udpRow("10.0.0.2", 1, 900_000),
		udpRow("10.0.0.3", 1, 400_000), udpRow("10.0.0.4", 1, 50_000)))
	got := blocked(st)
	slices.Sort(got)
	if !slices.Equal(got, []string{"10.0.0.2", "10.0.0.3"} /* the two largest */) {
		t.Fatalf("blocked %v, want the two largest bursts [10.0.0.2 10.0.0.3]", got)
	}
}

func TestIPv6DestinationGoesToTheIPv6Deny(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	eng.tick(agents("n1", udpRow("2001:db8::7", 1, 10)))
	eng.tick(agents("n1", udpRow("2001:db8::7", 1, 10+300_000)))
	c := st.Config()
	if len(c.BlockedIPv4) != 0 || !slices.Equal(c.BlockedIPv6, []string{"2001:db8::7"}) {
		t.Fatalf("ipv4 %v ipv6 %v, want the address in the IPv6 list only", c.BlockedIPv4, c.BlockedIPv6)
	}
}

func TestUnparsableDestinationIsNotBlocked(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	eng.tick(agents("n1", udpRow("not-an-ip", 1, 10)))
	eng.tick(agents("n1", udpRow("not-an-ip", 1, 10+300_000)))
	if got := blocked(st); len(got) != 0 {
		t.Fatalf("blocked %v", got)
	}
	if len(eng.StatusSnapshot().Recent) != 0 {
		t.Fatalf("recorded an action for an unparsable address")
	}
}

func TestBaselinesDoNotGrowWithChurn(t *testing.T) {
	eng, _ := newEngine(t, testConfig(), nil, true)
	eng.tick(agents("n1", udpRow("10.0.0.1", 1, 10), udpRow("10.0.0.2", 1, 10)))
	eng.tick(agents("n1", udpRow("10.0.0.3", 1, 10)))
	eng.mu.Lock()
	n := len(eng.lastPkts)
	eng.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d baselines kept, want 1: destinations that vanished are dropped", n)
	}
}

func TestExpiredCooldownEntriesArePruned(t *testing.T) {
	eng, _ := newEngine(t, testConfig(), nil, true)
	eng.mu.Lock()
	eng.seen["old"] = time.Now().Add(-2 * cooldown)
	eng.seen["fresh"] = time.Now()
	eng.mu.Unlock()
	eng.tick(nil)
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if _, ok := eng.seen["old"]; ok {
		t.Fatal("an entry past the cooldown was kept")
	}
	if _, ok := eng.seen["fresh"]; !ok {
		t.Fatal("a fresh entry was dropped")
	}
}

func TestConnRateFromAFinding(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	f := scandetect.Finding{ID: "f1", Type: scandetect.FindingPortScan, Namespace: "shop", Pod: "scanner-1", Workload: "scanner"}
	if !eng.mitigateConnRate(f) {
		t.Fatal("conn-rate was not applied")
	}
	rules := st.Config().ConnRateLimits
	if len(rules) != 1 || rules[0].PerSecond != 5 || rules[0].Selector.Namespace != "shop" ||
		rules[0].Selector.Pod != "scanner-1" || rules[0].Selector.WorkloadName != "scanner" || rules[0].CreatedBy != "automitigate" {
		t.Fatalf("rules = %+v", rules)
	}
	if !eng.already("f1") {
		t.Fatal("the finding is not in the cooldown")
	}
	a := eng.StatusSnapshot().Recent
	if len(a) != 1 || a[0].Kind != "conn_rate" || a[0].Target != "shop/scanner-1" || a[0].FindingID != "f1" {
		t.Fatalf("recent = %+v", a)
	}
}

func TestSYNFloodFindingDropsItsDestinationsAndTightensTheShield(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	f := scandetect.Finding{
		ID: "f2", Type: scandetect.FindingSYNFlood, Namespace: "shop", Pod: "flood-1",
		ExampleDsts: []string{"198.51.100.4:443", "198.51.100.5", "not-an-ip:80"},
	}
	if !eng.mitigateSYNFlood(f) {
		t.Fatal("syn-flood mitigation was not applied")
	}
	c := st.Config()
	if len(c.ConnRateLimits) != 1 {
		t.Fatalf("conn-rate rules = %+v", c.ConnRateLimits)
	}
	var addrs []string
	for _, e := range c.SynDrop {
		if e.Direction != "egress" {
			t.Fatalf("syn drop %+v is not egress", e)
		}
		addrs = append(addrs, e.Address)
	}
	if !slices.Equal(addrs, []string{"198.51.100.4", "198.51.100.5"}) {
		t.Fatalf("syn drops = %v, want the two parsable destinations (port stripped)", addrs)
	}
	if c.Shield == nil || c.Shield.SynPPS != 10000 || c.Shield.Mode != "enforce" {
		t.Fatalf("shield = %+v", c.Shield)
	}
	recent := eng.StatusSnapshot().Recent
	var detail string
	for _, a := range recent {
		if a.Kind == "conn_rate" {
			detail = a.Detail
		}
	}
	if detail != "syn_flood → conn-rate lease control" {
		t.Fatalf("conn-rate detail = %q", detail)
	}
}

func TestShieldOnlyEverGetsTighter(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	if _, err := st.SetShield(models.ShieldConfig{Mode: "audit", UDPPPS: 5000, SynPPS: 50000}, "test"); err != nil {
		t.Fatal(err)
	}
	eng.tightenShield("udp", 20000, "r1") // the existing 5000 is already tighter
	eng.tightenShield("syn", 10000, "r2") // the existing 50000 is looser
	sh := st.Config().Shield
	if sh.UDPPPS != 5000 {
		t.Fatalf("udpPps = %d, an existing tighter ceiling must be kept", sh.UDPPPS)
	}
	if sh.SynPPS != 10000 {
		t.Fatalf("synPps = %d, a looser ceiling must be lowered", sh.SynPPS)
	}
	if sh.Mode != "audit" {
		t.Fatalf("mode = %q, an operator's audit mode must not be changed", sh.Mode)
	}
}

func TestPreviewPredictsTickWithoutChangingAnything(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	// Unread destination: a tick would only seed it, so nothing to preview.
	pre := eng.Preview(agents("n1", udpRow("203.0.113.7", 1, 5_000_000))())
	if pre.WouldActCount != 0 || len(pre.Candidates) != 0 {
		t.Fatalf("previewed %+v for a destination live mode has not read", pre)
	}
	eng.tick(agents("n1", udpRow("203.0.113.7", 1, 5_000_000)))
	burst := agents("n1", udpRow("203.0.113.7", 1, 5_000_000+200_000))()
	for i := 0; i < 2; i++ { // twice: previewing never advances the baseline
		pre = eng.Preview(burst)
		if !pre.LeaseActive || pre.WouldActCount != 1 || len(pre.Candidates) != 1 || pre.Candidates[0].Target != "203.0.113.7" {
			t.Fatalf("preview %d = %+v, want one candidate for 203.0.113.7", i, pre)
		}
	}
	if got := blocked(st); len(got) != 0 || st.Config().Shield != nil {
		t.Fatalf("preview changed the store: blocked %v shield %+v", got, st.Config().Shield)
	}
	eng.tick(func() []models.AgentStatus { return burst })
	if got := blocked(st); len(got) != 1 {
		t.Fatalf("tick blocked %v, preview said it would block 203.0.113.7", got)
	}
	// Another burst on the same destination inside the cooldown is reported as skipped.
	pre = eng.Preview(agents("n1", udpRow("203.0.113.7", 1, 5_000_000+200_000+200_000))())
	if pre.SkippedRecent != 1 || pre.WouldActCount != 0 {
		t.Fatalf("after acting, preview = %+v, want the destination reported as in cooldown", pre)
	}
}

func TestPreviewWithoutLeaseOrWhenDisabled(t *testing.T) {
	eng, _ := newEngine(t, testConfig(), nil, false)
	eng.tick(agents("n1", udpRow("10.0.0.9", 1, 10)))
	pre := eng.Preview(agents("n1", udpRow("10.0.0.9", 1, 10+500_000))())
	if pre.LeaseActive || pre.WouldActCount != 0 || len(pre.Candidates) != 1 || pre.Candidates[0].Skipped != "no active enforce lease" {
		t.Fatalf("no lease: preview = %+v", pre)
	}
	off := testConfig()
	off.Enabled = false
	eng2, _ := newEngine(t, off, nil, true)
	if pre := eng2.Preview(nil); pre.Enabled || len(pre.Candidates) != 0 || pre.Note == "" {
		t.Fatalf("disabled: preview = %+v", pre)
	}
	var nilEng *Engine
	if pre := nilEng.Preview(nil); pre.Note != "disabled" {
		t.Fatalf("nil engine: preview = %+v", pre)
	}
	if st := nilEng.StatusSnapshot(); st.Enabled || st.Note != "disabled" {
		t.Fatalf("nil engine: status = %+v", st)
	}
}

func TestNewAppliesDefaultsAndDefaultConfigIsConservative(t *testing.T) {
	d := DefaultConfig()
	if d.Enabled || d.Interval != 30*time.Second || d.ConnRatePerSecond != 10 || d.UDPPacketDelta != 100000 || d.MaxActionsPerTick != 20 {
		t.Fatalf("DefaultConfig = %+v", d)
	}
	eng := New(nil, store.New(), nil, Config{Enabled: true})
	if eng.cfg.Interval != 30*time.Second || eng.cfg.ConnRatePerSecond != 10 || eng.cfg.MaxActionsPerTick != 20 || eng.cfg.UDPPacketDelta != 100000 {
		t.Fatalf("zero values were not defaulted: %+v", eng.cfg)
	}
}

func TestRunStopsWhenTheContextIsCancelledAndIsInertWhenDisabled(t *testing.T) {
	eng, _ := newEngine(t, testConfig(), nil, true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { eng.Run(ctx, nil); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	off := testConfig()
	off.Enabled = false
	eng2, _ := newEngine(t, off, nil, true)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	finished := make(chan struct{})
	go func() { eng2.Run(ctx2, nil); close(finished) }()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("a disabled engine's Run should return at once")
	}
}

// An empty selector matches no workload (workload.Match), so a conn-rate rule
// built from a finding with no namespace, pod or workload does nothing, and the
// API refuses to create one. The engine must not write it, and must not report
// it as an applied control.
func TestFindingWithoutAWorkloadGetsNoConnRateRule(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	f := scandetect.Finding{ID: "node-1", Type: scandetect.FindingPortScan, Node: "n1", Comm: "scanner"}
	if eng.mitigateConnRate(f) {
		t.Fatal("reported a conn-rate control for a finding with no workload")
	}
	if rules := st.Config().ConnRateLimits; len(rules) != 0 {
		t.Fatalf("wrote an empty-selector rule that matches nothing: %+v", rules)
	}
	if a := eng.StatusSnapshot().Recent; len(a) != 0 {
		t.Fatalf("recorded an action that did nothing: %+v", a)
	}
}

func TestSYNFloodWithoutAWorkloadStillDropsItsDestinationsAndTightensTheShield(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	f := scandetect.Finding{ID: "node-syn", Type: scandetect.FindingSYNFlood, Node: "n1", ExampleDsts: []string{"203.0.113.9:443"}}
	if !eng.mitigateSYNFlood(f) {
		t.Fatal("the destination and shield controls were not applied")
	}
	c := st.Config()
	if len(c.ConnRateLimits) != 0 {
		t.Fatalf("empty-selector conn-rate rule written: %+v", c.ConnRateLimits)
	}
	if c.Shield == nil || c.Shield.SynPPS != 10000 {
		t.Fatalf("shield = %+v, want SYN ceiling 10000", c.Shield)
	}
	if len(c.SynDrop) != 1 {
		t.Fatalf("syn drops = %+v, want one", c.SynDrop)
	}
	if !eng.already("node-syn") {
		t.Fatal("the finding is not in the cooldown, so every tick would repeat it")
	}
}

func TestSYNFloodWithoutAWorkloadOrDestinationsDoesNothing(t *testing.T) {
	cfg := testConfig()
	cfg.ShieldSynPPS = 0
	eng, st := newEngine(t, cfg, nil, true)
	if eng.mitigateSYNFlood(scandetect.Finding{ID: "x", Type: scandetect.FindingSYNFlood}) {
		t.Fatal("claimed to act with nothing to act on")
	}
	if c := st.Config(); len(c.ConnRateLimits) != 0 || len(c.SynDrop) != 0 || c.Shield != nil {
		t.Fatalf("config changed: %+v", c)
	}
}

// Loopback, unspecified, multicast and link-local addresses are not
// destinations anyone can be flooding through the node: a deny rule for them
// protects nothing and one for the wrong class can break local services.
func TestHighUDPToANonRoutableAddressIsNeverBlocked(t *testing.T) {
	for _, dst := range []string{"127.0.0.1", "0.0.0.0", "224.0.0.251", "239.255.255.250", "255.255.255.255", "169.254.169.254", "::1", "::", "ff02::fb", "fe80::1"} {
		eng, st := newEngine(t, testConfig(), nil, true)
		eng.tick(agents("n1", udpRow(dst, 1, 1_000)))
		eng.tick(agents("n1", udpRow(dst, 1, 1_000+500_000)))
		if got := blocked(st); len(got) != 0 {
			t.Errorf("blocked %v for a burst to %s", got, dst)
		}
		if st.Config().Shield != nil {
			t.Errorf("shield tightened for a burst to %s", dst)
		}
		pre := eng.Preview(agents("n1", udpRow(dst, 1, 1_000+900_000))())
		if pre.WouldActCount != 0 {
			t.Errorf("preview says it would act on %s: %+v", dst, pre)
		}
	}
}

func TestPreviewDoesNotCountAFindingWithoutAWorkload(t *testing.T) {
	det := scandetect.New(scandetect.Config{Window: time.Minute, MaxDestIPs: 1, MaxDestPorts: 1, MinAttempts: 1, MaxWorkloads: 10, MaxDestPerWorkload: 10, FindingsTTL: time.Hour, MaxFindings: 10})
	for i := 0; i < 5; i++ {
		det.Observe(scandetect.Event{Timestamp: time.Now(), Node: "n1", Comm: "hostproc", DstIP: "203.0.113." + string(rune('1'+i)), DstPort: uint16(1000 + i)})
	}
	eng, _ := newEngine(t, testConfig(), det, true)
	findings := det.Findings()
	if len(findings) == 0 {
		t.Skip("detector produced no finding for node-level traffic; cannot build the scenario")
	}
	pre := eng.Preview(nil)
	for _, f := range findings {
		if f.Namespace == "" && f.Pod == "" && f.Workload == "" && f.Type != scandetect.FindingSYNFlood && pre.WouldActCount != 0 {
			t.Fatalf("preview would act on workload-less %s finding: %+v", f.Type, pre)
		}
	}
}

// The documented contract is that auto-mitigate fails open when the lease ends.
// The shield has its own mode, so what the engine did to it must be undone too.
func TestShieldTightenedByTheEngineIsUndoneWhenTheLeaseEnds(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	eng.tick(agents("n1", udpRow("203.0.113.7", 1, 1_000)))
	eng.tick(agents("n1", udpRow("203.0.113.7", 1, 1_000+500_000)))
	sh := st.Config().Shield
	if sh == nil || sh.Mode != "enforce" || sh.UDPPPS != 20000 {
		t.Fatalf("engine did not tighten the shield: %+v", sh)
	}
	cfg, err := st.SetMode("observe", 0, "op")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Shield == nil || cfg.Shield.Mode != "off" || cfg.Shield.UDPPPS != 0 {
		t.Fatalf("shield still enforcing after the lease ended: %+v", cfg.Shield)
	}
	if got := cfg.BlockedIPv4; len(got) != 0 {
		t.Fatalf("blocked = %v: the engine's deny outlived its lease", got)
	}
}

// What the engine added must be gone before the next enforce, the operator's
// own rules must not, and a rule the operator re-adds becomes theirs.
func TestEngineRulesEndWithTheLease(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	if _, err := st.AddBlocked("198.51.100.1", "op"); err != nil {
		t.Fatal(err)
	}
	eng.tick(agents("n1", udpRow("203.0.113.7", 1, 1_000), udpRow("203.0.113.8", 1, 1_000)))
	eng.tick(agents("n1", udpRow("203.0.113.7", 1, 501_000), udpRow("203.0.113.8", 1, 501_000)))
	if !eng.mitigateConnRate(scandetect.Finding{ID: "c", Type: scandetect.FindingFanOut, Namespace: "a", Pod: "p"}) {
		t.Fatal("no conn-rate")
	}
	if got := st.Config(); len(got.BlockedIPv4) != 3 || len(got.ConnRateLimits) != 1 {
		t.Fatalf("setup: %v %v", got.BlockedIPv4, got.ConnRateLimits)
	}
	if _, err := st.AddBlocked("203.0.113.8", "op"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetMode("observe", 0, "op"); err != nil {
		t.Fatal(err)
	}
	cfg, err := st.SetMode("enforce", time.Minute, "op")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.BlockedIPv4, []string{"198.51.100.1", "203.0.113.8"}) || len(cfg.ConnRateLimits) != 0 {
		t.Fatalf("after the lease: %v %v", cfg.BlockedIPv4, cfg.ConnRateLimits)
	}
}

// The SYN-drop path must apply the same destination filter as the UDP path:
// a flood finding listing the metadata address, loopback or a multicast group
// must not turn into a SYN-drop rule for it.
func TestSYNFloodNeverDropsANonBlockableDestination(t *testing.T) {
	eng, st := newEngine(t, testConfig(), nil, true)
	f := scandetect.Finding{ID: "f3", Type: scandetect.FindingSYNFlood, Node: "n1",
		ExampleDsts: []string{"169.254.169.254:80", "127.0.0.1:80", "0.0.0.0", "224.0.0.251", "255.255.255.255", "198.51.100.7:443"}}
	if !eng.mitigateSYNFlood(f) {
		t.Fatal("not applied")
	}
	var addrs []string
	for _, e := range st.Config().SynDrop {
		addrs = append(addrs, e.Address)
	}
	if !slices.Equal(addrs, []string{"198.51.100.7"}) {
		t.Fatalf("syn drops = %v, want only 198.51.100.7", addrs)
	}
}
