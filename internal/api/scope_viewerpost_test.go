// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/oidcauth"
)

// These viewer-role POSTs read every agent's counters or the whole flow log and
// return pod and namespace names without looking at the caller's scope.
func TestScopedCredentialsCannotUseUnfilteredComputePOSTs(t *testing.T) {
	e := newAuthEnv(t, false)
	addServiceCred(t, e, "ns-viewer", oidcauth.RoleViewer, []string{"team-a"}, nil, nil)
	addServiceCred(t, e, "all-viewer", oidcauth.RoleViewer, nil, nil, nil)
	if len(viewerPOSTUnscoped) < 4 {
		t.Fatalf("expected the unfiltered compute POSTs to be listed, got %d", len(viewerPOSTUnscoped))
	}
	for pat := range viewerPOSTUnscoped {
		if !viewerPOST[pat] {
			t.Errorf("%s is in viewerPOSTUnscoped but not viewerPOST", pat)
		}
		method, path := concreteRoute(pat)
		body := "{}"
		if strings.Contains(pat, "deny/preview") {
			body = `{"kind":"ip","value":"203.0.113.9"}`
		}
		rec := e.do(method, path, "ns-viewer", body, nil)
		if rec.Code != http.StatusForbidden {
			t.Errorf("scoped viewer on %s: %d %s, want 403", pat, rec.Code, rec.Body)
		}
		if rec := e.do(method, path, "all-viewer", body, nil); rec.Code == http.StatusForbidden || rec.Code == http.StatusUnauthorized {
			t.Errorf("unscoped viewer refused on %s: %d %s", pat, rec.Code, rec.Body)
		}
	}
}
