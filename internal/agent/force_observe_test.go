// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"testing"
	"time"
)

// A failed forceObserve must not forget the enforcement lease: the Run loop
// only retries the local expiry while enforceUntil is set, so clearing it before
// the config_map write succeeds leaves a stale deny state with nothing left to
// retry it.
func TestForceObserveFailureKeepsLeaseForRetry(t *testing.T) {
	until := time.Now().Add(-time.Second)
	a := &Agent{enforceUntil: until}
	if err := a.forceObserve(); err == nil {
		t.Fatal("expected an error with no collection")
	}
	if !a.enforceUntil.Equal(until) {
		t.Fatalf("enforceUntil = %v after failed forceObserve, want it kept (%v) so expiry is retried", a.enforceUntil, until)
	}
}

// An IPv4-mapped IPv6 CIDR must never become an IPv4 trie key with a prefix
// beyond 32 bits (the kernel rejects it and the whole config apply then fails
// on every tick).
func TestCIDRTrieKeyMappedIPv4(t *testing.T) {
	_, _, is4, ok := cidrTrieKey("::ffff:10.0.0.0/104", 2)
	if !ok || !is4 {
		t.Fatalf("mapped /104 should become an IPv4 key, is4=%v ok=%v", is4, ok)
	}
	k4, _, _, _ := cidrTrieKey("::ffff:10.0.0.0/104", 2)
	if got := native.Uint32(k4[0:4]); got != 8+8 {
		t.Fatalf("prefix = %d, want 16", got)
	}
	_, k6, is4, ok := cidrTrieKey("::ffff:0.0.0.0/64", 1)
	if !ok || is4 || native.Uint32(k6[0:4]) != 8+64 {
		t.Fatalf("short mapped CIDR should stay IPv6: is4=%v ok=%v", is4, ok)
	}
	k4, _, is4, ok = cidrTrieKey("10.1.0.0/16", 1)
	if !ok || !is4 || native.Uint32(k4[0:4]) != 24 {
		t.Fatalf("plain IPv4 changed: %v %v", is4, ok)
	}
	if _, _, _, ok := cidrTrieKey("bogus", 1); ok {
		t.Fatal("bad CIDR accepted")
	}
}
