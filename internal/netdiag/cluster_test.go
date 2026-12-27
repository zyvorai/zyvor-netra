// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package netdiag

import (
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func TestServicesWithoutEndpoints(t *testing.T) {
	sel := func(app string) map[string]string { return map[string]string{"app": app} }
	services := []models.ServiceInfo{
		{Name: "ok", Namespace: "a", Selector: sel("ok")},
		{Name: "typo", Namespace: "a", Selector: sel("okk")},
		{Name: "crash", Namespace: "a", Selector: sel("crash")},
		{Name: "manual", Namespace: "a"},
		{Name: "other-ns", Namespace: "b", Selector: sel("ok")},
	}
	pods := []models.PodInfo{
		{Namespace: "a", Labels: sel("ok"), Ready: true, Phase: "Running"},
		{Namespace: "a", Labels: sel("crash"), Phase: "Pending"},
	}
	got, more := ServicesWithoutEndpoints(services, pods)
	var names []string
	for _, f := range got {
		names = append(names, f.Subject)
	}
	if strings.Join(names, " ") != "a/crash a/typo b/other-ns" || more != 0 {
		t.Fatalf("%v %d", names, more)
	}
	if !strings.Contains(got[0].Evidence[1], "1 matching pods (1 Pending)") || !strings.Contains(got[1].Evidence[1], "no pending or running pod") {
		t.Fatalf("%v %v", got[0].Evidence, got[1].Evidence)
	}
	many := make([]models.ServiceInfo, maxClusterFindings+3)
	for i := range many {
		many[i] = models.ServiceInfo{Name: "s", Namespace: "n", Selector: sel("none")}
	}
	if got, more := ServicesWithoutEndpoints(many, nil); len(got) != maxClusterFindings || more != 3 {
		t.Fatalf("%d %d", len(got), more)
	}
}

func TestDNSSearchExpansion(t *testing.T) {
	for name, want := range map[string]bool{
		"api.github.com.shop.svc.cluster.local": true,
		"api.github.com.svc.cluster.local.":     true,
		"api.github.com.cluster.local":          true,
		"db.shop.svc.cluster.local":             false,
		"kubernetes.default.svc.cluster.local":  false,
		"web.other.svc.shop.svc.cluster.local":  false,
		"api.github.com":                        false,
		// Already in-cluster names with another suffix appended.
		"kubernetes.default.svc.other.svc.cluster.local":           false,
		"hubble-relay.kube-system.svc.cluster.local.cluster.local": false,
		"web.other.svc.cluster.local.shop.svc.cluster.local":       false,
	} {
		if got := expandedName(name, "shop"); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	stat := func(workload string, failures uint64) models.DNSHealthStat {
		return models.DNSHealthStat{Name: "api.github.com.shop.svc.cluster.local", Namespace: "shop", WorkloadName: workload, Failures: failures}
	}
	got := dnsFindings([]models.DNSHealthStat{stat("web", 6), stat("web", 6), stat("quiet", 2), {Name: "nope.example", Failures: 100}})
	if len(got) != 1 || got[0].Subject != "shop/web" || !strings.HasPrefix(got[0].Evidence[0], "12 failed") {
		t.Fatalf("%+v", got)
	}
}
