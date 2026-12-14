// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package policy

import (
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func TestBuildEntityTrimsAndRejectsBlank(t *testing.T) {
	out, err := Build(models.BuildPolicyRequest{Name: "x", Selector: map[string]string{"app": "a"}, Kind: "entity", To: []string{" world ", ""}})
	if err != nil {
		t.Fatal(err)
	}
	if s := string(out); !contains(s, "\"world\"") || contains(s, "\" world \"") || contains(s, "\"\"") {
		t.Fatalf("entities not cleaned: %s", s)
	}
	if _, err := Build(models.BuildPolicyRequest{Name: "x", Selector: map[string]string{"app": "a"}, Kind: "entity", To: []string{" "}}); err == nil {
		t.Fatal("a blank entity list was accepted")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
