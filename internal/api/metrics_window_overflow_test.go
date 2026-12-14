// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"fmt"
	"math"
	"net/http"
	"testing"
)

// A window whose length overflows int64 wraps to a negative number, which used
// to slip past the "window is limited" check.
func TestMetricsWindowLengthOverflowIsRejected(t *testing.T) {
	_, h := metricsTestServer(t)
	for _, base := range []string{"/api/v1/metrics/anomalies", "/api/v1/metrics/evidence?context=net.net&"} {
		sep := "?"
		if base[len(base)-1] == '&' {
			sep = ""
		}
		path := fmt.Sprintf("%s%safter=%d&before=%d", base, sep, math.MinInt64+10, math.MaxInt64-10)
		if code, body := authedGet(t, h, path); code != http.StatusBadRequest {
			t.Errorf("%s: %d %v, want 400", path, code, body)
		}
	}
}
