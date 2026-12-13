// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package collectors

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFilesystemsClampsInconsistentStatfs(t *testing.T) {
	// Free > Blocks happens on some network and FUSE filesystems; unsigned
	// subtraction must not produce ~2^64 "used" values.
	statfs = func(string) (fsUsage, error) {
		return fsUsage{BlockSize: 4096, Blocks: 100, Free: 150, Avail: 160, Inodes: 10, InodesFree: 20}, nil
	}
	t.Cleanup(func() { statfs = platformStatfs })
	proc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "1"), 0o755); err != nil {
		t.Fatal(err)
	}
	mi := "36 35 0:30 / /data rw - nfs4 srv:/x rw\n"
	if err := os.WriteFile(filepath.Join(proc, "1", "mountinfo"), []byte(mi), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &Filesystems{fs: fsys{proc: proc}}
	e := NewEmitter()
	e.Begin(time.Unix(1_700_000_000, 0))
	if err := f.Collect(time.Now(), e); err != nil {
		t.Fatal(err)
	}
	if len(e.Samples()) == 0 {
		t.Fatal("no samples")
	}
	for _, s := range e.Samples() {
		if s.V < 0 || s.V > 1e9 {
			t.Fatalf("%s/%s = %g, implausible (unsigned underflow)", s.Series.Context, s.Series.Dimension, s.V)
		}
	}
}
