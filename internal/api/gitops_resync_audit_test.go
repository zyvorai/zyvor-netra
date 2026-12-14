// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/gitops"
	"github.com/zyvorai/netra/internal/store"
)

// A resync applies a policy through the GitOps pipeline, which records the
// apply under the fixed actor "gitops". When an operator forces it, the audit
// log must also say who did.
func TestGitOpsResyncAuditNamesTheOperator(t *testing.T) {
	st := store.New()
	s := &Server{store: st, gitops: gitops.New(slog.New(slog.DiscardHandler), fakeKubeForCNP(t), st, gitops.Config{Dir: t.TempDir()})}
	body := `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"a","namespace":"prod"},"spec":{"endpointSelector":{"matchLabels":{"app":"a"}},"egress":[{"toCIDR":["10.0.0.0/24"]}]}}`
	r := httptest.NewRequest("POST", "/api/v1/policies/gitops/resync", strings.NewReader(body))
	r.Header.Set("X-Netra-Actor", "alice")
	rec := httptest.NewRecorder()
	s.gitopsResync(rec, r)
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, e := range st.Audit(0) {
		if e.Action == "policy.gitops.resync" && e.Actor == "alice" && e.Target == "prod/a" {
			return
		}
	}
	t.Fatalf("no policy.gitops.resync event naming alice; audit: %+v", st.Audit(0))
}
