// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A policy body over the limit used to be cut at the limit and then parsed, so
// a YAML manifest cut at a line boundary was planned or applied as a smaller
// policy. It must be refused as too large instead.
func TestPolicyBodiesOverTheLimitAreRefused(t *testing.T) {
	s, h := newCaptureTestServer()
	s.ciliumEnabled = true
	big := bytes.Repeat([]byte("x"), 2<<20+1)
	list := bytes.Repeat([]byte("x"), 1<<20+1)
	for path, body := range map[string][]byte{
		"/api/v1/policies/plan": big, "/api/v1/policies/apply": big, "/api/v1/policies/simulate": big,
		"/api/v1/intel/preview": list, "/api/v1/watchlist/match": list,
	} {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer ci-test-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: %d %s, want 413", path, rec.Code, rec.Body.String())
		}
	}
}
