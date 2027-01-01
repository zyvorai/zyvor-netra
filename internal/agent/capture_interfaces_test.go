// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agent

import (
	"slices"
	"testing"
)

func TestCaptureInterfacesPrefersConfigured(t *testing.T) {
	a := &Agent{interfaces: []string{"cni0"}}
	if got := a.captureInterfaces(); !slices.Equal(got, []string{"cni0"}) {
		t.Fatalf("got %v", got)
	}
}
