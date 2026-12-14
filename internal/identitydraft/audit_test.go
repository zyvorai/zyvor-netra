// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package identitydraft

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func twoWorkloads(n int) []models.AgentStatus {
	var wl []models.WorkloadIdentity
	var tls []models.TLSMetadataStat
	for i := 0; i < n; i++ {
		pod := fmt.Sprintf("p-%d", i)
		wl = append(wl, models.WorkloadIdentity{Namespace: "prod", Pod: pod, WorkloadKind: "Deployment", WorkloadName: pod,
			ServiceAccountName: "default", Labels: map[string]string{"app": fmt.Sprintf("app%d", i)}})
		tls = append(tls, models.TLSMetadataStat{SNI: "x.example.com", Handshakes: 1, Namespace: "prod", Pod: pod})
	}
	return []models.AgentStatus{{AgentReport: models.AgentReport{Workloads: wl, TLSMetadata: tls}}}
}

func TestDraftsSharingAServiceAccountGetDistinctPolicyNames(t *testing.T) {
	res := Build(twoWorkloads(2), 10)
	if res.Count != 2 {
		t.Fatalf("count=%d", res.Count)
	}
	names := map[string]bool{}
	for _, d := range res.Drafts {
		m := d.Draft["ciliumManifest"].(map[string]any)["metadata"].(map[string]any)
		names[m["name"].(string)] = true
	}
	if len(names) != 2 {
		t.Fatalf("two drafts would overwrite each other on apply: %v", names)
	}
}

func TestDraftOrderIsDeterministic(t *testing.T) {
	agents := twoWorkloads(12)
	ids := func() []string {
		var out []string
		for _, d := range Build(agents, 5).Drafts {
			out = append(out, d.ID)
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
