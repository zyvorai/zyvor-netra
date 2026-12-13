// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"net/http"
	"testing"
)

// A mistyped since or until used to be ignored, so the answer covered the
// default 15 minutes while looking like it covered what the caller asked for.
func TestInvestigateConnectionRejectsABadTimeWindow(t *testing.T) {
	e := newAuthEnv(t, false)
	const path = "/api/v1/investigate/connection"
	for _, q := range []string{
		"?since=yesterday", "?since=-5m", "?until=tomorrow",
		"?since=2026-01-02T00:00:00Z&until=2026-01-01T00:00:00Z",
	} {
		if rec := e.do("GET", path+q, testAPIKey, "", nil); rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s: %d %s, want 400", q, rec.Code, rec.Body)
		}
	}
	if rec := e.do("POST", path, testAPIKey, `{"since":"nonsense"}`, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("POST bad since: %d %s", rec.Code, rec.Body)
	}
	for _, q := range []string{"", "?since=30m", "?since=2026-01-01T00:00:00Z&until=2026-01-02T00:00:00Z"} {
		if rec := e.do("GET", path+q, testAPIKey, "", nil); rec.Code != http.StatusOK {
			t.Errorf("GET %q: %d %s, want 200", q, rec.Code, rec.Body)
		}
	}
}
