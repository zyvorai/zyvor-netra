// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package kube

import (
	"os"
	"testing"
)

func TestInCluster(t *testing.T) {
	if _, err := os.Stat(saTokenPath); err == nil {
		t.Skip("running inside a cluster")
	}
	for host, want := range map[string]bool{"": false, "10.0.0.1": true} {
		t.Setenv("KUBERNETES_SERVICE_HOST", host)
		c, err := NewFromEnvironment()
		if err != nil {
			t.Fatal(err)
		}
		if c.InCluster() != want {
			t.Errorf("host %q: InCluster=%v", host, c.InCluster())
		}
	}
}
