// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package policypack

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func instances(n int) []models.AgentStatus {
	var wl []models.WorkloadIdentity
	var tls []models.TLSMetadataStat
	for i := 0; i < n; i++ {
		pod := fmt.Sprintf("api-%d", i)
		wl = append(wl, models.WorkloadIdentity{Namespace: "prod", Pod: pod, WorkloadKind: "Deployment", WorkloadName: pod,
			Labels: map[string]string{"app.kubernetes.io/name": "api", "app.kubernetes.io/instance": fmt.Sprintf("i%d", i)}})
		tls = append(tls, models.TLSMetadataStat{SNI: "github.com", Namespace: "prod", Pod: pod})
	}
	return []models.AgentStatus{{AgentReport: models.AgentReport{Workloads: wl, TLSMetadata: tls}}}
}

func TestPacksForDifferentInstancesGetDistinctNames(t *testing.T) {
	res := Build(instances(2), []string{"github.com"}, 10)
	if res.Count != 2 {
		t.Fatalf("count=%d", res.Count)
	}
	if res.Packs[0].Name == res.Packs[1].Name || res.Packs[0].ID == res.Packs[1].ID {
		t.Fatalf("two packs share a name and would overwrite each other: %q", res.Packs[0].Name)
	}
}

func TestPackOrderIsDeterministic(t *testing.T) {
	agents := instances(12)
	ids := func() []string {
		var out []string
		for _, p := range Build(agents, []string{"github.com"}, 5).Packs {
			out = append(out, p.ID)
		}
		return out
	}
	want := ids()
	for i := 0; i < 30; i++ {
		if got := ids(); !reflect.DeepEqual(got, want) {
			t.Fatalf("run %d differs: %v vs %v", i, got, want)
		}
	}
}
