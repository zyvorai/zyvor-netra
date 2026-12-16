// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package ai

import (
	"strings"
	"testing"
)

func TestStatusDoesNotEchoProviderCredentials(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"https://api.example.com/v1", "https://api.example.com/v1"},
		{"https://user:s3cret@api.example.com/v1", "https://api.example.com/v1"},
		{"https://api.example.com/v1?api_key=s3cret#frag", "https://api.example.com/v1"},
		{"::not a url", ""},
	} {
		if got := displayURL(c.in); got != c.want {
			t.Errorf("displayURL(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	t.Setenv("NETRA_AI_API_KEY", "k")
	t.Setenv("NETRA_AI_BASE_URL", "https://user:s3cret@api.example.com/v1?key=s3cret")
	if st := CurrentStatus(); strings.Contains(st.Provider, "s3cret") || st.Provider != "https://api.example.com/v1" {
		t.Fatalf("status leaks the provider URL's credentials: %q", st.Provider)
	}
}
