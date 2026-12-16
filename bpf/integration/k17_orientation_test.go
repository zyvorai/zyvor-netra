// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux && bpfintegration

package bpfintegration

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestK17SnapshotServer is the in-kernel half of scripts/k17-tcpevents-orientation.sh.
// It does nothing unless K17_DIR is set. It loads the real TCP event sensors,
// then serves snapshots on request: when a file <K17_DIR>/req.<label> appears it
// writes <K17_DIR>/snap.<label>.json and removes the request; <K17_DIR>/quit
// ends the test. The script generates all traffic itself.
func TestK17SnapshotServer(t *testing.T) {
	dir := os.Getenv("K17_DIR")
	if dir == "" {
		t.Skip("K17_DIR not set; this test is driven by scripts/k17-tcpevents-orientation.sh")
	}
	s := loadTCPEvents(t, nil)
	if err := os.WriteFile(filepath.Join(dir, "ready"), []byte(strings.Join(s.Attached(), ",")), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(150 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(dir, "quit")); err == nil {
			return
		}
		reqs, _ := filepath.Glob(filepath.Join(dir, "req.*"))
		for _, r := range reqs {
			label := strings.TrimPrefix(filepath.Base(r), "req.")
			b, err := json.Marshal(snap(t, s))
			if err != nil {
				t.Fatal(err)
			}
			tmp := filepath.Join(dir, "snap."+label+".tmp")
			if err := os.WriteFile(tmp, b, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(tmp, filepath.Join(dir, "snap."+label+".json")); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(r)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("K17 snapshot server timed out waiting for quit")
}
