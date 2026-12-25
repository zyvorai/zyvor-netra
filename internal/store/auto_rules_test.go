// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// A restart ends the lease, so what auto-mitigate added under it goes too,
// including rules from a state file written before they were marked.
func TestAutoRulesDoNotSurviveARestart(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "state.json")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.SetMode("enforce", time.Hour, "op"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddBlocked("198.51.100.1", "op"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddBlockedAuto("203.0.113.7"); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if legacy {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(b, &m); err != nil {
				t.Fatal(err)
			}
			delete(m, "autoRules")
			b, _ = json.Marshal(m)
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		s, err = Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.Config().BlockedIPv4; !slices.Equal(got, []string{"198.51.100.1"}) {
			t.Errorf("legacy=%v: blocked = %v", legacy, got)
		}
		_ = s.Close()
	}
}
