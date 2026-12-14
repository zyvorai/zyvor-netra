// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package appcat

import (
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func TestCappedOnlyWhenAMatchWasDropped(t *testing.T) {
	agents := []models.AgentStatus{{AgentReport: models.AgentReport{Node: "n", TLSMetadata: []models.TLSMetadataStat{
		{SNI: "a.cloudfront.net"}, {SNI: "unmatched.example.invalid"},
	}}}}
	res := Match(agents, nil, 1)
	if res.Count != 1 || res.Capped {
		t.Fatalf("nothing was dropped but capped=%v count=%d", res.Capped, res.Count)
	}
	agents[0].TLSMetadata = append(agents[0].TLSMetadata, models.TLSMetadataStat{SNI: "b.cloudfront.net"})
	if res = Match(agents, nil, 1); !res.Capped {
		t.Fatal("a matching host was dropped but capped=false")
	}
}
