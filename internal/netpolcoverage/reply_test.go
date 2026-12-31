// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package netpolcoverage

import (
	"testing"

	"github.com/zyvorai/netra/internal/flowlog"
)

// A reply to the workload's own connection arrives on ingress but is not public
// ingress.
func TestRepliesAreNotPublicIngress(t *testing.T) {
	reply := flow("ns", "web-1", "web", "203.0.113.5", "ingress", 100)
	reply.Protocol = "tcp"
	request := flow("ns", "web-1", "web", "203.0.113.6", "ingress", 100)
	request.Protocol, request.Port = "tcp", 8080
	r := Build(pods(t, pod("ns", "web-1", "web")), nil, []flowlog.Record{reply, request}, Options{Now: now, All: true})
	if got := find(t, r, "web-rs").PublicIn.Peers; got != 1 {
		t.Fatalf("public ingress peers = %d, want 1", got)
	}
}
