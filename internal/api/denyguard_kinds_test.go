// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/leaserails"
)

const kindsProtected = "203.0.113.10/32,keep.example.com,process:kubelet"

var deniedKinds = []struct{ name, method, path, body string }{
	{"dns", "POST", "/api/v1/ebpf/dns", `{"name":"keep.example.com"}`},
	{"sni", "POST", "/api/v1/ebpf/sni", `{"name":"keep.example.com"}`},
	{"process", "POST", "/api/v1/ebpf/process", `{"name":"kubelet"}`},
	{"uid 0", "POST", "/api/v1/ebpf/uid", `{"uid":0}`},
	{"capability", "POST", "/api/v1/ebpf/capability", `{"name":"CAP_NET_ADMIN"}`},
	{"rate limit", "PUT", "/api/v1/ebpf/rate", `{"destination":"203.0.113.10","pps":1}`},
}

func TestRailsCoverOtherDenyKindsWhileEnforcing(t *testing.T) {
	t.Setenv("NETRA_PROTECTED_DESTINATIONS", kindsProtected)
	t.Setenv("NETRA_LEASE_BREAK_GLASS_REQUIRED", "true")
	for _, tc := range deniedKinds {
		t.Run(tc.name, func(t *testing.T) {
			h, s := guardServer(t)
			before := s.store.Config().Revision
			rr := guardDo(h, tc.method, tc.path, tc.body, "")
			if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), leaserails.CodeProtected) {
				t.Fatalf("status %d: %s", rr.Code, rr.Body)
			}
			if got := s.store.Config().Revision; got != before {
				t.Fatalf("refused rule changed the config")
			}
			if rr := guardDo(h, tc.method, tc.path, tc.body, "INC-4411 containment"); rr.Code != http.StatusOK {
				t.Fatalf("break-glass refused: %d %s", rr.Code, rr.Body)
			}
		})
	}
}

func TestEnforceStartJudgesOtherDenyKinds(t *testing.T) {
	t.Setenv("NETRA_PROTECTED_DESTINATIONS", kindsProtected)
	t.Setenv("NETRA_LEASE_BREAK_GLASS_REQUIRED", "true")
	for _, tc := range deniedKinds {
		t.Run(tc.name, func(t *testing.T) {
			s, h := dsServer(t, leaserails.Config{})
			s.initLeaseRails()
			if rr := guardDo(h, tc.method, tc.path, tc.body, ""); rr.Code != http.StatusOK {
				t.Fatalf("staging in observe: %d %s", rr.Code, rr.Body)
			}
			code, out := setMode(h, map[string]any{"mode": "enforce"})
			if code != http.StatusUnprocessableEntity || trip(out) != leaserails.CodeProtected {
				t.Fatalf("want a protected refusal, got %d %v", code, out)
			}
		})
	}
}

// NetPol v2 drops in observe mode too, so its deny rules are judged whenever
// they come into force.
func TestRailsCoverNetPolDenies(t *testing.T) {
	t.Setenv("NETRA_PROTECTED_DESTINATIONS", kindsProtected)
	t.Setenv("NETRA_LEASE_BREAK_GLASS_REQUIRED", "true")
	const enable = "/api/v1/ebpf/netpol/v2/config"
	for _, rule := range []string{
		`{"selector":{"namespace":"a"},"peerIpv4":"203.0.113.10","action":"deny","direction":"egress"}`,
		`{"selector":{"namespace":"a"},"port":53,"protocol":"UDP","action":"deny","direction":"egress"}`,
	} {
		s, h := dsServer(t, leaserails.Config{})
		s.initLeaseRails()
		// Engine on, then the rule.
		if rr := guardDo(h, "PUT", enable, `{"enabled":true}`, ""); rr.Code != http.StatusOK {
			t.Fatalf("enable: %d %s", rr.Code, rr.Body)
		}
		rr := guardDo(h, "POST", "/api/v1/ebpf/netpol/rules", rule, "")
		if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "take effect at once") {
			t.Fatalf("add %s: %d %s", rule, rr.Code, rr.Body)
		}
		if n := len(s.store.Config().NetPolRules); n != 0 {
			t.Fatalf("refused rule staged (%d)", n)
		}
		// Rule staged while off, then the engine.
		if rr := guardDo(h, "PUT", enable, `{"enabled":false}`, ""); rr.Code != http.StatusOK {
			t.Fatal(rr.Body)
		}
		if rr := guardDo(h, "POST", "/api/v1/ebpf/netpol/rules", rule, ""); rr.Code != http.StatusOK {
			t.Fatalf("staging while off: %d %s", rr.Code, rr.Body)
		}
		if rr := guardDo(h, "PUT", enable, `{"enabled":true}`, ""); rr.Code != http.StatusUnprocessableEntity {
			t.Fatalf("enabling: %d %s", rr.Code, rr.Body)
		}
		if rr := guardDo(h, "PUT", enable, `{"enabled":true}`, "INC-4411 containment"); rr.Code != http.StatusOK {
			t.Fatalf("break-glass: %d %s", rr.Code, rr.Body)
		}
	}
}

func TestMaxDurationBoundsDefaultDenyAndIsolation(t *testing.T) {
	s, h := dsServer(t, leaserails.Config{MaxDuration: 2 * time.Minute})
	body := `{"mode":"enforce","rules":[{"cidr":"10.0.0.0/8"}]}`
	rr := guardDo(h, "PUT", "/api/v1/ebpf/node-isolation/n1?lease=30m", body, "")
	if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), leaserails.CodeMaxDuration) {
		t.Fatalf("isolation: %d %s", rr.Code, rr.Body)
	}
	if rr := guardDo(h, "PUT", "/api/v1/ebpf/node-isolation/n1?lease=2m", body, ""); rr.Code != http.StatusOK {
		t.Fatalf("isolation at the maximum: %d %s", rr.Code, rr.Body)
	}
	deny := `{"selector":{"namespace":"a"},"enabled":true,"lease":"30m"}`
	rcpt, err := s.store.IssuePreflight([]byte(deny), "medium", "t", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("PUT", "/api/v1/ebpf/netpol/default-deny", strings.NewReader(deny))
	req.Header.Set("Authorization", "Bearer k")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Netra-Plan-Token", rcpt.Token)
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	if res.Code != http.StatusUnprocessableEntity || !strings.Contains(res.Body.String(), leaserails.CodeMaxDuration) {
		t.Fatalf("default-deny: %d %s", res.Code, res.Body)
	}
	if n := len(s.store.Config().NetPolDefaultDenies); n != 0 {
		t.Fatalf("default-deny applied (%d)", n)
	}
}
