// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func configJSON(t *testing.T, e *authEnv) string {
	t.Helper()
	b, err := json.Marshal(e.srv.store.Config())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInvalidRulesAreRejectedAndChangeNothing(t *testing.T) {
	e := newAuthEnv(t, false)
	long := strings.Repeat("a", 64)
	cases := []struct{ method, path, body string }{
		{"PUT", "/api/v1/ebpf/mode", `{"mode":"block"}`},
		{"PUT", "/api/v1/ebpf/mode", `{"mode":""}`},
		{"PUT", "/api/v1/ebpf/mode?lease=59s", `{"mode":"enforce"}`},
		{"PUT", "/api/v1/ebpf/mode?lease=24h1s", `{"mode":"enforce"}`},
		{"PUT", "/api/v1/ebpf/mode?lease=0", `{"mode":"enforce"}`},
		{"PUT", "/api/v1/ebpf/mode?lease=-1h", `{"mode":"enforce"}`},
		{"PUT", "/api/v1/ebpf/mode?lease=forever", `{"mode":"enforce"}`},
		{"PUT", "/api/v1/ebpf/mode", `{"mode":"enforce","permanent":true}`},
		{"POST", "/api/v1/ebpf/deny", `{"ip":""}`},
		{"POST", "/api/v1/ebpf/deny", `{"ip":"203.0.113.0/24"}`},
		{"POST", "/api/v1/ebpf/deny", `{"ip":"example.com"}`},
		{"POST", "/api/v1/ebpf/deny", `{"ip":"203.0.113.1","direction":"sideways"}`},
		{"POST", "/api/v1/ebpf/deny", `{"ip":"203.0.113.1","extra":1}`},
		{"POST", "/api/v1/ebpf/allow", `{"ip":"999.1.1.1"}`},
		{"POST", "/api/v1/ebpf/cidr", `{"cidr":"203.0.113.1","direction":"egress"}`},
		{"POST", "/api/v1/ebpf/cidr", `{"cidr":"203.0.113.0/33","direction":"egress"}`},
		{"POST", "/api/v1/ebpf/cidr", `{"cidr":"203.0.113.0/24","direction":"out"}`},
		{"POST", "/api/v1/ebpf/allow-cidr", `{"cidr":"bad"}`},
		{"POST", "/api/v1/ebpf/syn-drop", `{"address":"203.0.113.1","direction":"both"}`},
		{"POST", "/api/v1/ebpf/syn-drop", `{"address":"203.0.113.0/24","direction":"egress"}`},
		{"POST", "/api/v1/ebpf/syn-drop-cidr", `{"cidr":"203.0.113.1","direction":"egress"}`},
		{"POST", "/api/v1/ebpf/syn-drop-cidr", `{"cidr":"203.0.113.0/24"}`},
		{"POST", "/api/v1/ebpf/port", `{"port":0}`},
		{"POST", "/api/v1/ebpf/port", `{"port":65536}`},
		{"POST", "/api/v1/ebpf/port", `{"port":22,"protocol":"ICMP"}`},
		{"POST", "/api/v1/ebpf/port", `{"port":22,"direction":"x"}`},
		{"POST", "/api/v1/ebpf/allow-port", `{"port":0}`},
		{"POST", "/api/v1/ebpf/uid", `{"uid":-1}`},
		{"POST", "/api/v1/ebpf/uid", `{}`},
		{"POST", "/api/v1/ebpf/uid", `{"user":"root"}`},
		{"POST", "/api/v1/ebpf/allow-uid", `{}`},
		{"DELETE", "/api/v1/ebpf/uid/abc", ``},
		{"POST", "/api/v1/ebpf/dns", `{"name":""}`},
		{"POST", "/api/v1/ebpf/dns", `{"name":"-bad.example"}`},
		{"POST", "/api/v1/ebpf/dns", `{"name":"a..b"}`},
		{"POST", "/api/v1/ebpf/dns", `{"name":"` + long + `.example"}`},
		{"POST", "/api/v1/ebpf/sni", `{"name":"bad host"}`},
		{"POST", "/api/v1/ebpf/process", `{"name":"sixteen-bytes-xx"}`},
		{"POST", "/api/v1/ebpf/process", `{"name":"a\u0000b"}`},
		{"POST", "/api/v1/ebpf/capability", `{"name":"CAP_SYS_ADMIN_X"}`},
		{"POST", "/api/v1/ebpf/exehash-deny", `{"hash":"abc"}`},
		{"POST", "/api/v1/ebpf/exehash-deny", `{"hash":"` + strings.Repeat("z", 64) + `"}`},
		{"PUT", "/api/v1/ebpf/rate", `{"destination":"203.0.113.1"}`},
		{"PUT", "/api/v1/ebpf/rate", `{"destination":"203.0.113.1","pps":10000001}`},
		{"PUT", "/api/v1/ebpf/rate", `{"destination":"203.0.113.0/24","pps":1}`},
		{"PUT", "/api/v1/ebpf/shield", `{"mode":"on"}`},
		{"PUT", "/api/v1/ebpf/shield", `{"mode":"enforce","protectedIpv4":["2001:db8::1"]}`},
		{"PUT", "/api/v1/ebpf/shield", `{"mode":"enforce","protectedIpv6":["10.0.0.1"]}`},
		{"PUT", "/api/v1/ebpf/shield", `{"mode":"enforce","synPps":10000001}`},
		{"PUT", "/api/v1/ebpf/shield", `{"mode":"enforce","burstSeconds":61}`},
		{"PUT", "/api/v1/ebpf/scope", `{"mode":"some"}`},
		{"PUT", "/api/v1/ebpf/scope", `{"mode":"selected"}`},
		{"PUT", "/api/v1/ebpf/scope", `{"mode":"selected","scopes":[{}]}`},
		{"POST", "/api/v1/ebpf/netpol/rules", `{"selector":{},"port":80,"action":"allow"}`},
		{"POST", "/api/v1/ebpf/netpol/rules", `{"selector":{"namespace":"a"},"action":"allow"}`},
		{"POST", "/api/v1/ebpf/netpol/rules", `{"selector":{"namespace":"a"},"peerIpv4":"2001:db8::1","action":"allow"}`},
		{"POST", "/api/v1/ebpf/netpol/rules", `{"selector":{"namespace":"a"},"port":80,"action":"log"}`},
		{"POST", "/api/v1/ebpf/conn-rate-limit", `{"selector":{"namespace":"a"},"perSecond":0}`},
		{"POST", "/api/v1/ebpf/conn-rate-limit", `{"selector":{},"perSecond":5}`},
	}
	before := configJSON(t, e)
	for _, c := range cases {
		rec := e.do(c.method, c.path, testAPIKey, c.body, map[string]string{"X-Netra-Confirm-Risk": "high"})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s %s: got %d, want 400: %s", c.method, c.path, c.body, rec.Code, rec.Body.String())
		}
		if got := configJSON(t, e); got != before {
			t.Fatalf("%s %s %s changed the config: %s", c.method, c.path, c.body, got)
		}
	}
}

func TestModeLeaseDefaultsAndBounds(t *testing.T) {
	e := newAuthEnv(t, false)
	for query, want := range map[string]time.Duration{"": 15 * time.Minute, "?lease=1m": time.Minute, "?lease=24h": 24 * time.Hour} {
		rec := e.do("PUT", "/api/v1/ebpf/mode"+query, testAPIKey, `{"mode":"ENFORCE"}`, nil)
		cfg := e.srv.store.Config()
		if rec.Code != http.StatusOK || cfg.Mode != "enforce" || cfg.EnforceUntil == nil || cfg.LeaseSeconds != int64(want/time.Second) {
			t.Errorf("%q: %d %+v", query, rec.Code, cfg)
		}
	}
}

func TestExeHashDenyNeedsRiskConfirmation(t *testing.T) {
	e := newAuthEnv(t, false)
	body := `{"hash":"` + strings.Repeat("a", 64) + `"}`
	if rec := e.do("POST", "/api/v1/ebpf/exehash-deny", testAPIKey, body, nil); rec.Code != http.StatusConflict {
		t.Fatalf("unconfirmed: %d", rec.Code)
	}
	if len(e.srv.store.Config().BlockedExeHashes) != 0 {
		t.Fatal("applied without confirmation")
	}
	if rec := e.do("POST", "/api/v1/ebpf/exehash-deny", testAPIKey, body, map[string]string{"X-Netra-Confirm-Risk": "high"}); rec.Code != http.StatusOK {
		t.Fatalf("confirmed: %d %s", rec.Code, rec.Body.String())
	}
}

// Default-deny is the widest control: it needs a receipt bound to the exact
// body, usable once, and a lease of at most an hour.
func TestDefaultDenyNeedsABoundSingleUseReceipt(t *testing.T) {
	e := newAuthEnv(t, false)
	set := func(body, token, confirm string) int {
		return e.do("PUT", "/api/v1/ebpf/netpol/default-deny", testAPIKey, body, map[string]string{"X-Netra-Plan-Token": token, "X-Netra-Confirm-Risk": confirm}).Code
	}
	receipt := func(body, risk string) string {
		r, err := e.srv.store.IssuePreflight([]byte(body), risk, "t", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return r.Token
	}
	body := `{"selector":{"namespace":"a"},"enabled":true,"lease":"10m"}`
	if c := set(body, "", ""); c != http.StatusPreconditionRequired {
		t.Errorf("no receipt: %d", c)
	}
	if c := set(body, "made-up", ""); c != http.StatusPreconditionFailed {
		t.Errorf("unknown receipt: %d", c)
	}
	if c := set(body, receipt(`{"selector":{"namespace":"b"},"enabled":true}`, "medium"), ""); c != http.StatusPreconditionFailed {
		t.Errorf("receipt for another body: %d", c)
	}
	for _, risk := range []string{"high", "critical"} {
		if c := set(body, receipt(body, risk), ""); c != http.StatusConflict {
			t.Errorf("unconfirmed %s risk: %d", risk, c)
		}
	}
	for _, lease := range []string{"59s", "61m", "x"} {
		b := `{"selector":{"namespace":"a"},"enabled":true,"lease":"` + lease + `"}`
		if c := set(b, receipt(b, "medium"), ""); c != http.StatusBadRequest {
			t.Errorf("lease %s: %d", lease, c)
		}
	}
	if n := len(e.srv.store.Config().NetPolDefaultDenies); n != 0 {
		t.Fatalf("a refused request activated default-deny (%d)", n)
	}
	tok := receipt(body, "critical")
	if c := set(body, tok, "critical"); c != http.StatusOK {
		t.Fatalf("valid: %d", c)
	}
	d := e.srv.store.Config().NetPolDefaultDenies
	if len(d) != 1 || d[0].EnabledUntil == nil || d[0].LeaseSeconds != 600 {
		t.Fatalf("%+v", d)
	}
	if c := set(body, tok, "critical"); c != http.StatusPreconditionFailed {
		t.Errorf("replayed receipt: %d", c)
	}
}
