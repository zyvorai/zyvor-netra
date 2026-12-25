//go:build linux

// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
)

// An upgrade that changes a map's layout must not leave the agent unable to
// load because the old map is still pinned. Needs root and a BPF filesystem.
func TestIncompatiblePinIsDroppedNotReused(t *testing.T) {
	dir, err := os.MkdirTemp("/sys/fs/bpf", "netra-test-")
	if err != nil {
		t.Skipf("no writable BPF filesystem: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	spec := func(value uint32) *ebpf.MapSpec {
		return &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: value, MaxEntries: 4}
	}
	for _, name := range []string{"same", "changed"} {
		m, err := ebpf.NewMap(spec(4))
		if err != nil {
			t.Skipf("cannot create maps: %v", err)
		}
		if err := m.Pin(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		_ = m.Close()
	}
	a := &Agent{pinPath: dir, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	cs := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{"same": spec(4), "changed": spec(8)}}
	repl := a.pinnedReplacements(cs, []string{"same", "changed"})
	defer closeMaps(repl)
	coll, err := ebpf.NewCollectionWithOptions(cs, ebpf.CollectionOptions{MapReplacements: repl})
	if err != nil {
		t.Fatalf("collection does not load: %v", err)
	}
	coll.Close()
	if repl["same"] == nil || repl["changed"] != nil {
		t.Fatalf("replacements = %v", repl)
	}
	if _, err := os.Stat(filepath.Join(dir, "changed")); !os.IsNotExist(err) {
		t.Fatalf("stale pin still there, so the new map cannot be pinned: %v", err)
	}
}
