// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestSessionLoginRefusesAfterRepeatedFailures(t *testing.T) {
	e := newAuthEnv(t, false)
	for i := 0; i < loginFailMax; i++ {
		if rec := e.do("POST", "/api/v1/session", "", `{"token":"nope"}`, nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", i, rec.Code)
		}
	}
	rec := e.do("POST", "/api/v1/session", "", `{"token":"nope"}`, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("after %d failures: %d, want 429", loginFailMax, rec.Code)
	}
	if n, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || n < 1 {
		t.Fatalf("Retry-After = %q", rec.Header().Get("Retry-After"))
	}
	// The correct token is refused too while blocked; otherwise the status
	// would tell a guesser which attempt was right.
	if rec := e.do("POST", "/api/v1/session", "", `{"token":"`+testAPIKey+`"}`, nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("correct token while blocked: %d", rec.Code)
	}
	// Bearer requests on other routes are not affected.
	if rec := e.do("GET", "/api/v1/whoami", testAPIKey, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("bearer whoami while session login is blocked: %d", rec.Code)
	}
}

func TestSessionLoginSuccessIsNotCounted(t *testing.T) {
	e := newAuthEnv(t, false)
	for i := 0; i < loginFailMax*2; i++ {
		if rec := e.do("POST", "/api/v1/session", "", `{"token":"`+testAPIKey+`"}`, nil); rec.Code != http.StatusOK {
			t.Fatalf("login %d: %d", i, rec.Code)
		}
	}
}

func TestLoginLimiterWindowResetsAndClientsAreIndependent(t *testing.T) {
	var l loginLimiter
	t0 := time.Unix(1_000_000, 0)
	for i := 0; i < loginFailMax; i++ {
		l.failed("a", t0)
	}
	if _, b := l.blocked("a", t0.Add(time.Second)); !b {
		t.Fatal("a not blocked after the maximum failures")
	}
	if _, b := l.blocked("b", t0); b {
		t.Fatal("b blocked by a's failures")
	}
	if _, b := l.blocked("a", t0.Add(loginFailWindow)); b {
		t.Fatal("a still blocked after the window")
	}
	l.failed("a", t0.Add(loginFailWindow+time.Second))
	if _, b := l.blocked("a", t0.Add(loginFailWindow+2*time.Second)); b {
		t.Fatal("a blocked by one failure in a fresh window")
	}
}

func TestLoginLimiterTableIsBounded(t *testing.T) {
	var l loginLimiter
	now := time.Unix(1_000_000, 0)
	for i := 0; i < loginTrackMax*2; i++ {
		l.failed(strconv.Itoa(i), now)
	}
	if len(l.fail) > loginTrackMax {
		t.Fatalf("table grew to %d, cap %d", len(l.fail), loginTrackMax)
	}
	// Expired entries are reclaimed so new clients are tracked again.
	l.failed("late", now.Add(2*loginFailWindow))
	if _, ok := l.fail["late"]; !ok {
		t.Fatal("new client not tracked after old windows expired")
	}
}
