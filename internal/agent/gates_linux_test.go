//go:build linux

// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// A process that stays denied is never absent from exehash_pids while the gate
// is reapplied. The map used to be emptied before /proc was rescanned, so every
// config change let denied binaries connect for the length of the scan.
func TestExeHashGateKeepsDeniedProcessWhileReapplying(t *testing.T) {
	f := newFakeMaps()
	a := newOrderAgent(f)
	a.procMetaEnabled = true
	me := uint32(os.Getpid())
	cfg := models.EBPFFastPathConfig{BlockedExeHashes: []string{fileSHA256(t, "/proc/self/exe")}}
	if err := a.applyExeHashGate(cfg); err != nil {
		t.Fatal(err)
	}
	m := f.get("exehash_pids")
	if !m.has(me) {
		t.Fatalf("own pid not denied: %v", m.data)
	}
	f.after = func(op string) {
		if !m.has(me) {
			t.Errorf("denied pid missing after %q", op)
		}
	}
	if err := a.applyExeHashGate(cfg); err != nil {
		t.Fatal(err)
	}
	f.after = nil
	if err := a.applyExeHashGate(models.EBPFFastPathConfig{}); err != nil {
		t.Fatal(err)
	}
	if len(m.data) != 0 {
		t.Fatalf("gate not cleared when the deny is removed: %v", m.data)
	}
}

// A process started after the config was applied is denied on a later tick even
// though the config revision has not changed.
func TestRefreshProcessGatesCoversNewProcesses(t *testing.T) {
	f := newFakeMaps()
	a := newOrderAgent(f)
	a.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	a.procMetaEnabled = true
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep binary")
	}
	cfg := models.EBPFFastPathConfig{BlockedExeHashes: []string{fileSHA256(t, sleep)}}
	if err := a.applyExeHashGate(cfg); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sleep, "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	a.refreshProcessGates(cfg)
	if !f.get("exehash_pids").has(uint32(cmd.Process.Pid)) {
		t.Fatalf("process started after the apply is not denied: %v", f.get("exehash_pids").data)
	}
}
