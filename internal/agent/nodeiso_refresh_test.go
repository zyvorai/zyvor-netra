// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

func rule(cidr string) []models.NodeIsolationRule {
	return []models.NodeIsolationRule{{CIDR: cidr, Protocol: "tcp", PortFrom: 443, PortTo: 443}}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

func TestRefreshControllerRulesFollowsDNSAndKeepsOldOnFailure(t *testing.T) {
	a := &Agent{server: "https://netra.example.test:8443"}
	var calls atomic.Int32
	resolve := func(string) []models.NodeIsolationRule {
		switch calls.Add(1) {
		case 1:
			return rule("10.0.0.1/32")
		case 2:
			return nil // DNS blocked/failed: keep the previous rules
		default:
			return rule("10.0.0.2/32")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.refreshControllerRules(ctx, resolve, 5*time.Millisecond, 5*time.Millisecond)
	waitFor(t, func() bool { r := a.controllerRulesNow(); return len(r) == 1 && r[0].CIDR == "10.0.0.1/32" })
	waitFor(t, func() bool { return calls.Load() >= 2 })
	if r := a.controllerRulesNow(); len(r) != 1 {
		t.Fatalf("failed resolution dropped the rules: %v", r)
	}
	waitFor(t, func() bool { r := a.controllerRulesNow(); return len(r) == 1 && r[0].CIDR == "10.0.0.2/32" })
}

func TestRefreshControllerRulesSkipsLiteralAddress(t *testing.T) {
	a := &Agent{server: "https://10.1.2.3:8443"}
	var calls atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	a.refreshControllerRules(ctx, func(string) []models.NodeIsolationRule { calls.Add(1); return nil }, time.Millisecond, time.Millisecond)
	if calls.Load() != 0 {
		t.Fatal("resolver ran for a literal address")
	}
}
