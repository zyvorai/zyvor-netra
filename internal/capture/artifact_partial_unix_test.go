// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux || darwin

package capture

import (
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// A record write that fails after writing some bytes must neither leave a
// torn record in the file nor let the accounted size drift from it.
func TestWriteFramePartialWriteKeepsAccountingAndFileConsistent(t *testing.T) {
	dir := t.TempDir()
	s, err := NewArtifactStore(dir, 5, 1<<20, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	id, err := s.Begin("n", "k", "q", "n", now)
	if err != nil {
		t.Fatal(err)
	}
	frame := EncodeFrame(Frame{ObservedAtUnixNano: now.UnixNano(), OrigLen: 4, Data: []byte{1, 2, 3, 4}})
	s.WriteFrame("n", frame) // 24 header + 16 + 4 = 44 bytes

	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Skip(err)
	}
	lim := old
	lim.Cur = 50 // the second record gets 6 of its 20 bytes
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
		t.Skip(err)
	}
	s.WriteFrame("n", frame)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}

	meta, ok := s.Finalize("n", now)
	if !ok {
		t.Fatal("no recording")
	}
	st, err := os.Stat(meta.Path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != meta.Bytes || meta.Frames != 1 || st.Size() != 44 {
		t.Fatalf("id=%s file=%d accounted=%d frames=%d, want 44/44/1", id, st.Size(), meta.Bytes, meta.Frames)
	}
}
