// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mtls_test

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/zyvorai/netra/internal/mtls"
)

func TestIdentityFromCertSPIFFE(t *testing.T) {
	u, err := url.Parse(mtls.SPIFFEPrefix + "worker-1")
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: "other"},
		URIs:         []*url.URL{u},
		DNSNames:     []string{"dns-name"},
	}
	id, ok := mtls.IdentityFromCert(cert)
	if !ok || id != "worker-1" {
		t.Fatalf("got %q %v", id, ok)
	}
}

func TestIdentityFromCertDNSFallback(t *testing.T) {
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "cn-only"},
		DNSNames:     []string{"node-a"},
	}
	id, ok := mtls.IdentityFromCert(cert)
	if !ok || id != "node-a" {
		t.Fatalf("got %q %v", id, ok)
	}
}

func reqWith(c *x509.Certificate) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{c}}}
	return r
}

func TestIdentityOrderAndFallbacks(t *testing.T) {
	spiffe := func(rest string) *url.URL { u, _ := url.Parse(mtls.SPIFFEPrefix + rest); return u }
	foreign, _ := url.Parse("spiffe://other.example/node/evil")
	cases := []struct {
		name string
		cert *x509.Certificate
		want string
		ok   bool
	}{
		{"spiffe trailing slash trimmed", &x509.Certificate{URIs: []*url.URL{spiffe("n1/")}}, "n1", true},
		{"foreign trust domain ignored, DNS used", &x509.Certificate{URIs: []*url.URL{foreign}, DNSNames: []string{"n2"}}, "n2", true},
		{"nil URI entry skipped", &x509.Certificate{URIs: []*url.URL{nil, spiffe("n3")}}, "n3", true},
		{"empty spiffe name skipped, falls to DNS", &x509.Certificate{URIs: []*url.URL{spiffe("")}, DNSNames: []string{"n4"}}, "n4", true},
		{"localhost and blanks skipped in DNS names", &x509.Certificate{DNSNames: []string{"localhost", "  ", "n5"}}, "n5", true},
		{"CN is the last resort", &x509.Certificate{DNSNames: []string{"localhost"}, Subject: pkix.Name{CommonName: " n6 "}}, "n6", true},
		{"nothing to identify by", &x509.Certificate{DNSNames: []string{"localhost"}}, "", false},
	}
	for _, c := range cases {
		id, ok := mtls.IdentityFromCert(c.cert)
		if id != c.want || ok != c.ok {
			t.Errorf("%s: got (%q, %v), want (%q, %v)", c.name, id, ok, c.want, c.ok)
		}
	}
	if id, ok := mtls.IdentityFromCert(nil); ok || id != "" {
		t.Fatalf("nil certificate: (%q, %v)", id, ok)
	}
}

func TestNodeIdentityAndMatchNode(t *testing.T) {
	r := reqWith(&x509.Certificate{DNSNames: []string{"Worker-A"}})
	if id, ok := mtls.NodeIdentity(r); !ok || id != "Worker-A" {
		t.Fatalf("NodeIdentity = (%q, %v)", id, ok)
	}
	for claimed, want := range map[string]bool{
		"worker-a": true, "  WORKER-A  ": true, "worker-b": false, "": false, "worker-a2": false,
	} {
		if got := mtls.MatchNode(r, claimed); got != want {
			t.Errorf("MatchNode(%q) = %v, want %v", claimed, got, want)
		}
	}
	// No verified certificate: never a match, whatever is claimed.
	plain := httptest.NewRequest("GET", "/", nil)
	if id, ok := mtls.NodeIdentity(plain); ok || id != "" {
		t.Fatalf("no TLS: (%q, %v)", id, ok)
	}
	if mtls.MatchNode(plain, "worker-a") || mtls.MatchNode(nil, "worker-a") {
		t.Fatal("matched without a verified certificate")
	}
	empty := httptest.NewRequest("GET", "/", nil)
	empty.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}}
	if _, ok := mtls.NodeIdentity(empty); ok {
		t.Fatal("an empty verified chain gave an identity")
	}
}

func TestURIForNodeRoundTrips(t *testing.T) {
	u := mtls.URIForNode("  worker-1 ")
	if u == nil || u.String() != "spiffe://netra.local/node/worker-1" {
		t.Fatalf("URIForNode = %v", u)
	}
	id, ok := mtls.IdentityFromCert(&x509.Certificate{URIs: []*url.URL{u}})
	if !ok || id != "worker-1" {
		t.Fatalf("round trip = (%q, %v)", id, ok)
	}
	if mtls.URIForNode("bad\x7fname") != nil {
		t.Fatal("an unparsable name should give nil")
	}
}

func TestBindNodeFromEnv(t *testing.T) {
	for v, want := range map[string]bool{"1": true, "true": true, "YES": true, " On ": true, "": false, "0": false, "false": false, "maybe": false} {
		t.Setenv("NETRA_AGENT_MTLS_BIND_NODE", v)
		if got := mtls.BindNodeFromEnv(); got != want {
			t.Errorf("NETRA_AGENT_MTLS_BIND_NODE=%q: %v, want %v", v, got, want)
		}
	}
}
