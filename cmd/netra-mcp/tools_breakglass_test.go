// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRuleToolsSendBreakGlassAsHeader(t *testing.T) {
	const why = "INC-4411 isolating the subnet"
	var hdr, body string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr = r.Header.Get("X-Netra-Break-Glass")
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer ts.Close()
	c := testClient(t, ts)
	for _, name := range []string{
		"netra_ebpf_deny_add", "netra_ebpf_cidr_add", "netra_ebpf_port_add", "netra_ebpf_uid_add",
		"netra_ebpf_dns_add", "netra_ebpf_sni_add", "netra_ebpf_process_add", "netra_ebpf_capability_add",
		"netra_ebpf_rate_set", "netra_ebpf_netpol_rule_add", "netra_ebpf_netpol_v2_config_set",
		"netra_ebpf_rules_patch", "netra_ebpf_rules_rollback", "netra_intel_apply", "netra_ebpf_ai_destinations_deny",
	} {
		arg := "breakGlass"
		if name == "netra_intel_apply" || name == "netra_ebpf_ai_destinations_deny" {
			arg = "break_glass"
		}
		hdr, body = "", ""
		args := map[string]any{arg: why, "id": "r1", "revision": "2", "confirm_risk": "high"}
		if res := callTool(t, c, true, name, args); res.IsError {
			t.Fatalf("%s: %+v", name, res)
		}
		if hdr != why || strings.Contains(body, why) {
			t.Fatalf("%s: header %q body %q", name, hdr, body)
		}
		hdr = ""
		delete(args, arg)
		if res := callTool(t, c, true, name, args); res.IsError || hdr != "" {
			t.Fatalf("%s without a justification: header %q %+v", name, hdr, res)
		}
	}
}
