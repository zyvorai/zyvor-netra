// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"net/http"
	"strings"
	"testing"
)

// The agent cannot program these into its address maps (IPv4-mapped IPv6 is
// skipped by the IPv6 sets; a zone does not parse), so accepting one would
// report a rule that is never applied.
func TestAddressesTheAgentCannotProgramAreRejected(t *testing.T) {
	e := newAuthEnv(t, false)
	before := configJSON(t, e)
	for _, addr := range []string{"::ffff:203.0.113.1", "fe80::1%eth0"} {
		for _, c := range []struct{ method, path, body string }{
			{"POST", "/api/v1/ebpf/deny", `{"ip":"` + addr + `","direction":"both"}`},
			{"POST", "/api/v1/ebpf/allow", `{"ip":"` + addr + `"}`},
		} {
			if rec := e.do(c.method, c.path, testAPIKey, c.body, nil); rec.Code != http.StatusBadRequest {
				t.Errorf("%s %s: got %d, want 400", c.path, addr, rec.Code)
			}
		}
		rec := e.do("POST", "/api/v1/ebpf/deny/import", testAPIKey, `{"entries":[{"type":"ip","value":"`+addr+`"}]}`, nil)
		if !strings.Contains(rec.Body.String(), `"failed":1`) {
			t.Errorf("import %s: %d %s", addr, rec.Code, rec.Body.String())
		}
	}
	for _, c := range []struct{ method, path, body string }{
		{"PUT", "/api/v1/ebpf/rate", `{"destination":"fe80::1%eth0","pps":5}`},
		{"POST", "/api/v1/ebpf/syn-drop", `{"address":"fe80::1%eth0","direction":"egress"}`},
	} {
		if rec := e.do(c.method, c.path, testAPIKey, c.body, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s: got %d, want 400", c.path, c.body, rec.Code)
		}
	}
	if got := configJSON(t, e); got != before {
		t.Fatalf("config changed: %s", got)
	}
}
