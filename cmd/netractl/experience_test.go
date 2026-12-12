// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"reflect"
	"testing"
)

func TestExperienceRowShowsTimingsAndTheRealRetransmitCount(t *testing.T) {
	got := experienceRow(map[string]any{
		"namespace": "payments", "pod": "gateway-1", "score": float64(55), "severity": "high",
		"avgConnectUs": float64(12000), "avgDnsUs": float64(245000),
		"retransmissions": float64(140), "dnsFailures": float64(6),
	})
	want := []string{"payments/gateway-1", "55", "high", "12ms", "245ms", "140", "6"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if len(got) != len(experienceHeaders) {
		t.Fatalf("%d columns for %d headers", len(got), len(experienceHeaders))
	}
}

func TestExperienceRowLeavesOutTimingsWithNoSamples(t *testing.T) {
	got := experienceRow(map[string]any{"namespace": "shop", "pod": "checkout-1", "score": float64(96), "severity": "low", "avgConnectUs": float64(850)})
	want := []string{"shop/checkout-1", "96", "low", "850µs", "—", "0", "0"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestExperienceRowAcceptsTheOlderFieldNames(t *testing.T) {
	got := experienceRow(map[string]any{"workload": "api", "retransmits": float64(7)})
	if got[0] != "api" { // namespace and pod are empty, so the workload name is used
		t.Fatalf("name column %q", got[0])
	}
	if got[5] != "7" {
		t.Fatalf("retransmits %q", got[5])
	}
}

func TestBoardLatencyUS(t *testing.T) {
	cases := map[float64]string{0: "—", -3: "—", 850: "850µs", 1500: "1.5ms", 12400: "12ms", 1_200_000: "1.2s", 25_000_000: "25s"}
	for in, want := range cases {
		if got := boardLatencyUS(in); got != want {
			t.Errorf("%v: got %q want %q", in, got, want)
		}
	}
	if boardLatencyUS(nil) != "—" {
		t.Error("nil should be a dash")
	}
}
