// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package slo

import (
	"sync"
	"testing"
	"time"
)

func TestNoBurnOnHealthyTraffic(t *testing.T) {
	r := New(DefaultConfig())
	r.Register(Definition{Name: "checkout", TargetPct: 99.9, Window: 30 * 24 * time.Hour})
	now := time.Now()
	const n = 10000
	for i := 0; i < n; i++ {
		// Observe requires non-decreasing timestamps (see its doc
		// comment) — insert oldest-first, ending at "now".
		r.Observe(Observation{
			Timestamp: now.Add(-time.Duration(n-1-i) * time.Second),
			Namespace: "payments", Workload: "checkout",
			Latency: 50 * time.Millisecond,
		})
	}
	alerts := r.Evaluate(now)
	if len(alerts) != 0 {
		t.Fatalf("unexpected alerts on healthy traffic: %+v", alerts)
	}
}

func TestPageBurnOnMassiveErrors(t *testing.T) {
	r := New(DefaultConfig())
	r.Register(Definition{Name: "checkout", TargetPct: 99.9, Window: 30 * 24 * time.Hour})
	now := time.Now()
	// Fill 1h of traffic with 50% errors, oldest-first (see Observe's
	// non-decreasing-timestamp requirement).
	const n = 3600
	for i := 0; i < n; i++ {
		err := i%2 == 0
		r.Observe(Observation{
			Timestamp: now.Add(-time.Duration(n-1-i) * time.Second),
			Namespace: "payments", Workload: "checkout",
			IsError: err,
		})
	}
	alerts := r.Evaluate(now)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d: %+v", len(alerts), alerts)
	}
	if alerts[0].Severity != BurnPage {
		t.Fatalf("severity = %v, want page", alerts[0].Severity)
	}
	if alerts[0].BurnRate < 14.4 {
		t.Fatalf("burn rate = %v, want >= 14.4", alerts[0].BurnRate)
	}
}

func TestTicketBurnOnLowErrors(t *testing.T) {
	r := New(DefaultConfig())
	r.Register(Definition{Name: "search", TargetPct: 99.9, Window: 30 * 24 * time.Hour})
	now := time.Now()
	// 6h of traffic, ~0.5% errors -> burn rate ~5x budget. Oldest-first.
	const n = 6 * 3600
	for i := 0; i < n; i++ {
		err := i%200 == 0
		r.Observe(Observation{
			Timestamp: now.Add(-time.Duration(n-1-i) * time.Second),
			Namespace: "default", Workload: "search",
			IsError: err,
		})
	}
	alerts := r.Evaluate(now)
	if len(alerts) == 0 {
		t.Fatal("expected ticket alert")
	}
	if alerts[0].Severity != BurnTicket {
		t.Fatalf("severity = %v, want ticket", alerts[0].Severity)
	}
}

func TestSuppressionOfDuplicates(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SweepEvery = 30 * time.Second
	r := New(cfg)
	r.Register(Definition{Name: "x", TargetPct: 99.9, Window: 24 * time.Hour})
	now := time.Now()
	const n = 3600
	for i := 0; i < n; i++ {
		r.Observe(Observation{
			Timestamp: now.Add(-time.Duration(n-1-i) * time.Second),
			IsError:   true,
		})
	}
	a1 := r.Evaluate(now)
	a2 := r.Evaluate(now.Add(1 * time.Second))
	if len(a1) != 1 || len(a2) != 0 {
		t.Fatalf("expected dedup: a1=%d a2=%d", len(a1), len(a2))
	}
}

func TestBudgetRemaining(t *testing.T) {
	r := New(DefaultConfig())
	r.Register(Definition{Name: "x", TargetPct: 99.0, Window: 1 * time.Hour})
	now := time.Now()
	// 99% errors = way over budget. Oldest-first (index 0 is the error
	// run; the single healthy sample lands last, closest to "now").
	const n = 100
	for i := 0; i < n; i++ {
		r.Observe(Observation{
			Timestamp: now.Add(-time.Duration(n-1-i) * time.Second),
			IsError:   i < 99,
		})
	}
	alerts := r.Evaluate(now)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
	if alerts[0].BudgetRemaining > 0.01 {
		t.Fatalf("budget remaining = %v, want near 0", alerts[0].BudgetRemaining)
	}
}

func TestConcurrentObserve(t *testing.T) {
	r := New(DefaultConfig())
	r.Register(Definition{Name: "x", TargetPct: 99.9, Window: time.Hour})
	var wg sync.WaitGroup
	now := time.Now()
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				r.Observe(Observation{Timestamp: now, IsError: i%10 == 0})
			}
		}()
	}
	wg.Wait()
	_ = r.Evaluate(now)
}

func TestRegisterRefusesBeyondMaxSLOs(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxSLOs = 2
	r := New(cfg)
	r.Register(Definition{Name: "a", TargetPct: 99.9, Window: time.Hour})
	r.Register(Definition{Name: "b", TargetPct: 99.9, Window: time.Hour})
	r.Register(Definition{Name: "c", TargetPct: 99.9, Window: time.Hour})
	r.mu.Lock()
	got := len(r.slos)
	r.mu.Unlock()
	if got != 2 {
		t.Fatalf("registered SLOs = %d, want 2 (MaxSLOs cap)", got)
	}
}

func TestObserveTrimsByWindowAndCap(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxObsPerSLO = 10
	r := New(cfg)
	r.Register(Definition{Name: "x", TargetPct: 99.9, Window: time.Minute})
	now := time.Now()
	// 5 observations well outside the 1-minute window.
	for i := 0; i < 5; i++ {
		r.Observe(Observation{Timestamp: now.Add(-time.Hour), IsError: false})
	}
	// 20 observations inside the window, exceeding MaxObsPerSLO. Inserted
	// oldest-first per Observe's non-decreasing-timestamp requirement.
	for i := 0; i < 20; i++ {
		r.Observe(Observation{Timestamp: now.Add(-time.Duration(19-i) * time.Second), IsError: false})
	}
	r.mu.Lock()
	n := len(r.slos["x"].obs)
	r.mu.Unlock()
	if n > cfg.MaxObsPerSLO {
		t.Fatalf("obs retained = %d, want <= %d (MaxObsPerSLO)", n, cfg.MaxObsPerSLO)
	}
}

func TestObserveOnlyMatchesScopedSLO(t *testing.T) {
	r := New(DefaultConfig())
	r.Register(Definition{Name: "checkout", Namespace: "payments", Workload: "checkout", TargetPct: 99.9, Window: time.Hour})
	now := time.Now()
	r.Observe(Observation{Timestamp: now, Namespace: "other", Workload: "other", IsError: true})
	r.mu.Lock()
	n := len(r.slos["checkout"].obs)
	r.mu.Unlock()
	if n != 0 {
		t.Fatalf("observation from an unrelated namespace/workload matched the SLO: %d obs", n)
	}
}

func TestEvaluateOrderIsDeterministic(t *testing.T) {
	r := New(DefaultConfig())
	now := time.Now()
	names := []string{"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "t0", "t1"}
	for _, n := range names {
		r.Register(Definition{Name: n, TargetPct: 99.9, Window: 24 * time.Hour})
	}
	for i := 0; i < 3600; i++ {
		r.Observe(Observation{Timestamp: now.Add(-time.Duration(3599-i) * time.Second), IsError: true})
	}
	alerts := r.Evaluate(now)
	if len(alerts) != len(names) {
		t.Fatalf("got %d alerts, want %d", len(alerts), len(names))
	}
	for i := 1; i < len(alerts); i++ {
		if alerts[i-1].SLO > alerts[i].SLO {
			t.Fatalf("alerts not ordered by SLO name: %s before %s", alerts[i-1].SLO, alerts[i].SLO)
		}
	}
}

func TestRebreachAfterRecoveryIsNotSuppressed(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SweepEvery = 30 * time.Second
	cfg.PageWindows = [][2]time.Duration{{time.Minute, 10 * time.Second}}
	cfg.TicketWindows = [][2]time.Duration{{time.Minute, 10 * time.Second}}
	r := New(cfg)
	r.Register(Definition{Name: "x", TargetPct: 99.9, Window: 24 * time.Hour})
	t0 := time.Now()
	feed := func(from, to time.Time, isErr bool) {
		for ts := from; !ts.After(to); ts = ts.Add(time.Second) {
			r.Observe(Observation{Timestamp: ts, IsError: isErr})
		}
	}
	feed(t0.Add(-60*time.Second), t0, true)
	if a := r.Evaluate(t0); len(a) != 1 {
		t.Fatalf("first breach: %d alerts", len(a))
	}
	// Recover: clean traffic for two minutes, the sweep sees no breach.
	feed(t0.Add(time.Second), t0.Add(120*time.Second), false)
	if a := r.Evaluate(t0.Add(120 * time.Second)); len(a) != 0 {
		t.Fatalf("recovered: %d alerts", len(a))
	}
	// Re-breach well inside 10 sweep periods of the first alert.
	feed(t0.Add(121*time.Second), t0.Add(180*time.Second), true)
	if a := r.Evaluate(t0.Add(180 * time.Second)); len(a) != 1 {
		t.Fatalf("re-breach suppressed: %d alerts", len(a))
	}
}

func TestReportedBurnRateIsHighestMatchingWindow(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PageWindows = [][2]time.Duration{{10 * time.Minute, time.Minute}, {time.Hour, 5 * time.Minute}}
	r := New(cfg)
	r.Register(Definition{Name: "x", TargetPct: 99.9, Window: 24 * time.Hour})
	now := time.Now()
	for ts := now.Add(-time.Hour); !ts.After(now); ts = ts.Add(10 * time.Second) {
		r.Observe(Observation{Timestamp: ts, IsError: now.Sub(ts) < 10*time.Minute})
	}
	a := r.Evaluate(now)
	if len(a) != 1 || a[0].Severity != BurnPage {
		t.Fatalf("alerts %+v", a)
	}
	// Short pair (10m long window) sees ~100% errors: rate ~1000, far above
	// the 1h pair's ~170.
	if a[0].BurnRate < 500 || a[0].LongWin != 10*time.Minute {
		t.Fatalf("reported rate %v over %v, want the highest (10m window)", a[0].BurnRate, a[0].LongWin)
	}
}
