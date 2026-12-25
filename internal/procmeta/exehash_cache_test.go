//go:build linux

package procmeta

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The digest cache must never serve the old digest for rewritten content, even
// when size and mtime are restored: exe-hash deny matches on this value.
func TestHashExeCacheSeesRewrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bin")
	digest := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	if err := os.WriteFile(p, []byte("aaaa"), 0o755); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // second read comes from the cache
		if got, _ := hashExe(p); got != digest("aaaa") {
			t.Fatalf("read %d: %s", i, got)
		}
	}
	// ctime has the kernel's coarse granularity; wait past one tick.
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(p, []byte("bbbb"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	if got, _ := hashExe(p); got != digest("bbbb") {
		t.Fatalf("stale digest after rewrite: %s", got)
	}
}

// A binary over 64MiB (the old limit) is hashed; one over MaxExeHashBytes is
// reported as too large rather than silently left without a digest. Sparse
// files keep this cheap.
func TestHashExeSizeLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(p, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(p, 65<<20); err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	h.Write(make([]byte, 65<<20))
	if got, large := hashExe(p); large || got != hex.EncodeToString(h.Sum(nil)) {
		t.Fatalf("65MiB: digest %q tooLarge %v", got, large)
	}
	if err := os.Truncate(p, MaxExeHashBytes+1); err != nil {
		t.Fatal(err)
	}
	if got, large := hashExe(p); !large || got != "" {
		t.Fatalf("over limit: digest %q tooLarge %v", got, large)
	}
}
