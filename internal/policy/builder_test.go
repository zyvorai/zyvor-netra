package policy

import (
	"encoding/json"
	"github.com/zyvorai/netra/internal/models"
	"strings"
	"testing"
)

func TestBuildFQDN(t *testing.T) {
	b, err := Build(models.BuildPolicyRequest{Name: "x", Namespace: "payments", Selector: map[string]string{"app": "pay"}, Kind: "fqdn", To: []string{"api.example.com"}, Port: 443, IncludeDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "toFQDNs") || !strings.Contains(s, "kube-dns") {
		t.Fatal(s)
	}
}
func TestEmptySelectorRejected(t *testing.T) {
	if _, err := Build(models.BuildPolicyRequest{Name: "x", Kind: "entity", To: []string{"world"}}); err == nil {
		t.Fatal("expected rejection")
	}
}

// Cilium reads ::ffff:a.b.c.d/N as an IPv6 range that no IPv4 packet is in, so
// a mapped destination must be emitted as the IPv4 range it names.
func TestBuildCIDRCanonicalisesIPv4Mapped(t *testing.T) {
	b, err := Build(models.BuildPolicyRequest{Name: "x", Selector: map[string]string{"app": "a"}, Kind: "cidr",
		To: []string{"::ffff:10.0.0.0/104", "::ffff:192.0.2.7", "2001:db8::/32", "::ffff:0:0/80"}})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Spec struct {
			Egress []struct {
				ToCIDR []string `json:"toCIDR"`
			} `json:"egress"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(doc.Spec.Egress[0].ToCIDR, ",")
	if want := "10.0.0.0/8,192.0.2.7/32,2001:db8::/32,::ffff:0.0.0.0/80"; got != want {
		t.Fatalf("toCIDR = %s, want %s", got, want)
	}
}
