// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package incidentbundle

import (
	"strings"
	"testing"
)

// TestScrubberHardening covers credential shapes that must be redacted:
// every case names a secret fragment that must not survive, and the output
// must verify clean (scrubber and verifier share secretRules).
func TestScrubberHardening(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r"
	pem := "-----BEGIN RSA PRIVATE KEY----- MIIEowIBAAKCAQEAxyz123 abcDEF456 -----END RSA PRIVATE KEY-----"
	cases := []struct{ name, in, leak string }{
		{"underscore client_secret", "client_secret=abc123", "abc123"},
		{"underscore aws secret", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENG", "wJalrXUtn"},
		{"underscore access_token", "access_token: abcdef", "abcdef"},
		{"underscore session token", "export AWS_SESSION_TOKEN=FwoGZXIvYXdz", "FwoGZXIvYXdz"},
		{"dashed api key", "x-api-key: abcdef123", "abcdef123"},
		{"quoted value with space", `token: "abc def"`, "def"},
		{"quoted password with spaces", `password = "my secret pw"`, "my secret pw"},
		{"single quoted with space", `secret='two words here'`, "words"},
		{"json quoted key and value", `{"api_key": "abc def ghi"}`, "ghi"},
		{"short bearer", "Authorization: Bearer abc", "abc"},
		{"short bearer alone", "got Bearer xyz12 from client", "xyz12"},
		{"anthropic key", "key sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", "AbCdEfGhIj"},
		{"openai key", "using sk-proj-AbCdEfGhIjKlMnOpQrStUvWx1234 now", "AbCdEfGhIj"},
		{"sk plain", "OPENAI sk-abcdefghijklmnopqrstuvwxyz123456", "abcdefghijklmnop"},
		{"jwt", "id " + jwt + " end", "dBjftJeZ"},
		{"aws key id", "key AKIAIOSFODNN7EXAMPLE used", "IOSFODNN7"},
		{"github ghp", "tok ghp_abcdefghijklmnopqrstuvwxyz0123", "abcdefghijklmnop"},
		{"github fine grained", "tok github_pat_11ABCDEFG0abcdefghijkl_mnopqrstuvwxyz0123456789", "mnopqrstuv"},
		{"slack bot", "xoxb-1234567890-abcdefghij", "abcdefghij"},
		{"slack user", "xoxp-1234567890-abcdefghij", "abcdefghij"},
		{"pem full block", "see " + pem + " done", "MIIEowIBAAKC"},
		{"pem truncated block", "-----BEGIN PRIVATE KEY----- MIIEvQIBADANBgkqhkiG9w0", "MIIEvQIBAD"},
		{"basic auth", "Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNz"},
		{"basic header only", "sent Basic dXNlcjpwYXNzd29yZA== upstream", "dXNlcjpwYXNz"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if len(scanString(c.in)) == 0 {
				t.Errorf("verifier missed %q", c.in)
			}
			r := NewRedactor(MaskNone, nil)
			out := r.String(c.in)
			if strings.Contains(out, c.leak) {
				t.Errorf("secret fragment %q survived: %q -> %q", c.leak, c.in, out)
			}
			if p := scanString(out); len(p) != 0 {
				t.Errorf("scrubbed output does not verify clean: %q -> %q: %v", c.in, out, p)
			}
		})
	}
}

func TestScrubberExactOutputs(t *testing.T) {
	for in, want := range map[string]string{
		`token: "abc def"`:          "[redacted]",
		`password = "my secret pw"`: "[redacted]",
		"client_secret=abc":         "[redacted]",
		"Authorization: Bearer abc": "[redacted]",
		"Bearer abc":                "[redacted]",
		"user=bob token=xyz99 ok":   "user=bob [redacted] ok",
	} {
		if got := NewRedactor(MaskNone, nil).String(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

// TestScrubberLeavesHarmlessText pins text the rules must not touch.
func TestScrubberLeavesHarmlessText(t *testing.T) {
	for _, s := range []string{
		"token bucket exhausted",
		"the secret to good tracing is sampling",
		"tokens: 5 remaining",
		"max_tokens: 4096",
		"token_count: 12",
		"author: bob",
		"password policy enforced for 3 users",
		"bearer of bad news",
		"task-force-delta-alpha-bravo-charlie",
		"2026-12-13T10:20:30.123Z",
		"sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		"commit 467b5ce1669f8f",
		"10.1.0.0/24 via 10.0.0.1 dev eth0",
		"fe80::1 neighbor reachable",
		"conntrack table 91% full",
		"Basic auth is disabled",
		"asked about the AKIA prefix",
	} {
		r := NewRedactor(MaskNone, nil)
		if out := r.String(s); out != s {
			t.Errorf("harmless text changed: %q -> %q", s, out)
		}
		if p := scanString(s); len(p) != 0 {
			t.Errorf("false positive on %q: %v", s, p)
		}
	}
}
