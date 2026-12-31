// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zyvorai/netra/internal/hubble"
	"github.com/zyvorai/netra/internal/store"
)

func TestFlowSummaryWithHubbleDisabled(t *testing.T) {
	t.Setenv("NETRA_HUBBLE_ENABLED", "false")
	t.Setenv("NETRA_API_KEY", "")
	hc, err := hubble.NewFromEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, hc, store.New()).Handler().
		ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/flows/summary", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("%d %s", rr.Code, rr.Body.String())
	}
}
