// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"context"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/zyvorai/netra/internal/ai"
	"github.com/zyvorai/netra/internal/faultexplain"
	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/tuning"
)

// explainFaultsEnv opts in to sending redacted findings to the AI provider.
// Setting NETRA_AI_API_KEY alone does not.
const explainFaultsEnv = "NETRA_AI_EXPLAIN_FAULTS"

// explainNetworkFaults serves
// GET /api/v1/netdiag/explain?window=5m&node=NAME&rewrite=true. The answer is
// built from measurements; rewrite adds a model's overview beside it, never in
// place of it (docs/network-diagnostics.md).
func (s *Server) explainNetworkFaults(w http.ResponseWriter, r *http.Request) {
	window, ok := diagnosticsWindow(w, r)
	if !ok {
		return
	}
	nd, agents := s.netDiagReport(r, window)
	samples := func(node string) []models.TuningSample { return s.store.TuningSamples(node, window) }
	report := faultexplain.Build(faultexplain.Input{NetDiag: nd, Tuning: tuning.Build(agents, samples), Agents: agents, Samples: samples})

	var provider *ai.Provider
	if strings.EqualFold(strings.TrimSpace(os.Getenv(explainFaultsEnv)), "true") {
		provider = ai.ProviderFromEnv()
	}
	report.RewriteAvailable = provider.Enabled()
	if r.URL.Query().Get("rewrite") == "true" {
		switch {
		case !provider.Enabled():
			report.NarrativeError = "AI overview is off: it needs NETRA_AI_API_KEY and " + explainFaultsEnv + "=true on the controller."
		case len(report.Explanations) == 0:
			report.NarrativeError = "There is no explanation to summarise."
		default:
			ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
			defer cancel()
			text, err := faultexplain.Narrate(ctx, provider, report)
			if err != nil {
				if s.log != nil {
					s.log.Warn("network fault overview failed", "error", err)
				}
				report.NarrativeError = "The AI provider could not be reached or gave no answer. The explanations below do not depend on it."
			} else {
				report.Narrative, report.NarrativeModel = text, provider.Model
			}
		}
	}
	writeJSON(w, http.StatusOK, report)
}
