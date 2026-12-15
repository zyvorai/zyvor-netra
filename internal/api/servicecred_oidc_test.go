// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/zyvorai/netra/internal/oidcauth"
)

func authEnvWithServiceCreds(t *testing.T, keys ...string) (*authEnv, *int32) {
	t.Helper()
	e := newAuthEnv(t, true)
	var compares int32
	orig := credCompare
	credCompare = func(h, p []byte) error {
		atomic.AddInt32(&compares, 1)
		return bcrypt.CompareHashAndPassword(h, p)
	}
	t.Cleanup(func() { credCompare = orig })
	for i, k := range keys {
		h, err := bcrypt.GenerateFromPassword([]byte(k), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		e.srv.serviceCreds = append(e.srv.serviceCreds, serviceCred{ID: string(rune('a' + i)), Role: oidcauth.RoleViewer, Hash: h})
	}
	return e, &compares
}

func TestValidJWTDoesNotPayForServiceCredentials(t *testing.T) {
	e, compares := authEnvWithServiceCreds(t, "svc-key-one-0123456789", "svc-key-two-0123456789")
	if rec := e.do("GET", "/api/v1/audit", e.idp.role(t, "viewer"), "", nil); !passed(rec) {
		t.Fatalf("valid viewer JWT refused: %d %s", rec.Code, rec.Body.String())
	}
	if got := atomic.LoadInt32(compares); got != 0 {
		t.Fatalf("a valid JWT ran %d bcrypt compares, want 0", got)
	}
}

func TestJWTShapedServiceKeyStillAuthenticates(t *testing.T) {
	e, _ := authEnvWithServiceCreds(t, "aaaa.bbbb.cccc-service-key")
	if rec := e.do("GET", "/api/v1/audit", "aaaa.bbbb.cccc-service-key", "", nil); !passed(rec) {
		t.Fatalf("service key that looks like a JWT refused: %d %s", rec.Code, rec.Body.String())
	}
}

func TestBadAndRolelessJWTsKeepTheirStatusWithServiceCredentials(t *testing.T) {
	e, _ := authEnvWithServiceCreds(t, "svc-key-one-0123456789")
	if rec := e.do("GET", "/api/v1/audit", "not.a.jwt", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("garbage JWT-shaped token: %d, want 401", rec.Code)
	}
	noRole := e.idp.token(t, func(c jwt.MapClaims) { c["roles"] = []string{"random"} })
	if rec := e.do("GET", "/api/v1/audit", noRole, "", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("valid JWT with no Netra role: %d, want 403", rec.Code)
	}
}

func TestCredentialChecksOverTheCapAre503WithRetryAfter(t *testing.T) {
	e, compares := authEnvWithServiceCreds(t, "svc-key-one-0123456789")
	for e.srv.credCache.acquire() {
	}
	rec := e.do("GET", "/api/v1/audit", "some-unknown-bearer-token", "", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("over the cap: %d, want 503 (%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}
	if got := atomic.LoadInt32(compares); got != 0 {
		t.Fatalf("bcrypt ran over the cap: %d", got)
	}
	// Static keys never depend on a slot.
	if rec := e.do("GET", "/api/v1/audit", testAPIKey, "", nil); !passed(rec) {
		t.Fatalf("static admin key refused while the cap is full: %d", rec.Code)
	}
}
