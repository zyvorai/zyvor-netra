// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/zyvorai/netra/internal/oidcauth"
)

func credTestServer(t *testing.T, keys ...string) (*Server, *int32, *time.Time) {
	t.Helper()
	var compares int32
	orig := credCompare
	credCompare = func(h, p []byte) error {
		atomic.AddInt32(&compares, 1)
		return bcrypt.CompareHashAndPassword(h, p)
	}
	t.Cleanup(func() { credCompare = orig })
	s := &Server{}
	for i, k := range keys {
		h, err := bcrypt.GenerateFromPassword([]byte(k), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		s.serviceCreds = append(s.serviceCreds, serviceCred{ID: fmt.Sprint("c", i), Role: oidcauth.RoleViewer, Hash: h})
	}
	now := time.Unix(1_700_000_000, 0)
	s.credCache.clock = func() time.Time { return now }
	return s, &compares, &now
}

func TestServiceCredVerifiedTokenIsNotHashedAgain(t *testing.T) {
	s, compares, _ := credTestServer(t, "key-one-0123456789", "key-two-0123456789")
	for i := 0; i < 5; i++ {
		p, res := s.matchServiceCred("key-two-0123456789")
		if res != credMatch || p.name != "svc:c1" {
			t.Fatalf("call %d: %v %q", i, res, p.name)
		}
	}
	if got := atomic.LoadInt32(compares); got != 2 {
		t.Fatalf("bcrypt compares = %d, want 2 (one pass over the two credentials, then cached)", got)
	}
}

func TestServiceCredRejectedTokenIsNotHashedAgain(t *testing.T) {
	s, compares, now := credTestServer(t, "key-one-0123456789", "key-two-0123456789")
	for i := 0; i < 5; i++ {
		if _, res := s.matchServiceCred("wrong-token"); res != credNoMatch {
			t.Fatalf("call %d: %v", i, res)
		}
	}
	if got := atomic.LoadInt32(compares); got != 2 {
		t.Fatalf("bcrypt compares = %d, want 2", got)
	}
	*now = now.Add(credNegTTL + time.Second)
	s.matchServiceCred("wrong-token")
	if got := atomic.LoadInt32(compares); got != 4 {
		t.Fatalf("after the TTL the token is checked again: compares = %d, want 4", got)
	}
}

func TestServiceCredCacheExpires(t *testing.T) {
	s, compares, now := credTestServer(t, "key-one-0123456789")
	s.matchServiceCred("key-one-0123456789")
	*now = now.Add(credPosTTL + time.Second)
	if _, res := s.matchServiceCred("key-one-0123456789"); res != credMatch {
		t.Fatal("still valid after expiry")
	}
	if got := atomic.LoadInt32(compares); got != 2 {
		t.Fatalf("compares = %d, want 2 (re-verified after the TTL)", got)
	}
}

func TestServiceCredCacheIsBounded(t *testing.T) {
	s, _, _ := credTestServer(t, "key-one-0123456789")
	for i := 0; i < credCacheMax+50; i++ {
		s.matchServiceCred(fmt.Sprint("bad-", i))
	}
	s.credCache.mu.Lock()
	n := len(s.credCache.neg)
	s.credCache.mu.Unlock()
	if n > credCacheMax {
		t.Fatalf("negative cache holds %d entries, max %d", n, credCacheMax)
	}
}

func TestServiceCredBusyWhenAllSlotsTaken(t *testing.T) {
	s, compares, _ := credTestServer(t, "key-one-0123456789")
	for s.credCache.acquire() { // take every slot
	}
	if _, res := s.matchServiceCred("key-one-0123456789"); res != credBusy {
		t.Fatalf("result = %v, want credBusy", res)
	}
	if got := atomic.LoadInt32(compares); got != 0 {
		t.Fatalf("bcrypt ran while over the cap: %d", got)
	}
	// A busy refusal is not a verdict: it must not be cached as a rejection.
	s.credCache.release()
	if _, res := s.matchServiceCred("key-one-0123456789"); res != credMatch {
		t.Fatalf("after a slot frees the valid key must match, got %v", res)
	}
}

func TestServiceCredCachedTokenStillServedWhenBusy(t *testing.T) {
	s, _, _ := credTestServer(t, "key-one-0123456789")
	if _, res := s.matchServiceCred("key-one-0123456789"); res != credMatch {
		t.Fatal("first match")
	}
	for s.credCache.acquire() {
	}
	if _, res := s.matchServiceCred("key-one-0123456789"); res != credMatch {
		t.Fatalf("a verified token must not need a slot, got %v", res)
	}
}
