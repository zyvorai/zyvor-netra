// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package health

import (
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func TestSearchPathMissesAreNotDNSFailures(t *testing.T) {
	row := func(name string, failures uint64) models.DNSHealthStat {
		return models.DNSHealthStat{CgroupID: 1, Name: name, Responses: 10, Failures: failures}
	}
	got := anomalies([]models.AgentStatus{{AgentReport: models.AgentReport{DNSHealth: []models.DNSHealthStat{
		row("google.com", 0),
		row("google.com.default.svc.cluster.local", 10),
		row("google.com.cluster.local", 10),
		row("redis.other.svc.cluster.local", 0),
		row("redis.other.default.svc.cluster.local", 10),
		row("gone.default.svc.cluster.local", 10), // nothing resolved it: a real failure
	}}}})
	var names []string
	for _, a := range got {
		if a.Kind == "dns-failure" {
			names = append(names, a.Subject)
		}
	}
	if len(names) != 1 || names[0] != "gone.default.svc.cluster.local:53" {
		t.Fatalf("dns-failure subjects: %v", names)
	}
}
