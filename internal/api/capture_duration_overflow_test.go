// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import "testing"

// durationSeconds is multiplied by time.Second; a huge value overflows int64
// into a negative duration, which passed the "cannot exceed" check and made a
// capture that had already expired.
func TestValidateCaptureRequestRejectsOverflowingDuration(t *testing.T) {
	for _, secs := range []int{9223372037, 1 << 62, 301} {
		_, status, msg := validateCaptureRequest("n1", captureRequestBody{Protocol: "tcp", DurationSeconds: secs})
		if status != 400 {
			t.Errorf("durationSeconds=%d: status %d (%q), want 400", secs, status, msg)
		}
	}
	if spec, status, msg := validateCaptureRequest("n1", captureRequestBody{Protocol: "tcp", DurationSeconds: 300}); status != 0 || spec.ExpiresAt.IsZero() {
		t.Errorf("300s should be accepted: %d %q", status, msg)
	}
}
