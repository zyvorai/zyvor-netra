// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package catdeny

import (
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func TestBuildSocial(t *testing.T) {
	agents := []models.AgentStatus{{
		AgentReport: models.AgentReport{
			TLSMetadata: []models.TLSMetadataStat{{SNI: "facebook.com", Handshakes: 2}},
		},
	}}
	res := Build(agents, nil, 20)
	if res.Count < 1 {
		t.Fatalf("%+v", res)
	}
}

// SNI and Host values come from the traffic of any pod. One that is not a
// hostname must never reach the copy-paste CLI line or the lease body.
func TestBuildSkipsHostThatIsNotAHostname(t *testing.T) {
	agents := []models.AgentStatus{{
		AgentReport: models.AgentReport{
			TLSMetadata: []models.TLSMetadataStat{
				{SNI: "$(touch /tmp/x).facebook.com", Handshakes: 2},
				{SNI: "a; reboot #.facebook.com", Handshakes: 2},
				{SNI: "Facebook.com.", Handshakes: 1},
				{SNI: "facebook.com", Handshakes: 1},
			},
		},
	}}
	res := Build(agents, nil, 20)
	if res.Count != 1 {
		t.Fatalf("want exactly one draft for facebook.com, got %+v", res.Drafts)
	}
	if d := res.Drafts[0]; d.Host != "facebook.com" || d.CLI != "netractl ebpf sni add facebook.com egress" {
		t.Fatalf("%+v", d)
	}
}
