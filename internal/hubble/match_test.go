// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package hubble

import "testing"

// A namespace+pod filter must match one endpoint on both fields, not the
// namespace on one side and the pod name on the other.
func TestMatchFlowJSONNamespacePodSameEndpoint(t *testing.T) {
	f := Filter{Namespace: "team-a", Pod: "web"}
	cross := []byte(`{"source":{"namespace":"team-a","podName":"db-0"},"destination":{"namespace":"team-b","podName":"web-1"}}`)
	if MatchFlowJSON(cross, f) {
		t.Fatal("flow with team-a/db-0 -> team-b/web-1 matched namespace=team-a pod=web")
	}
	same := []byte(`{"source":{"namespace":"team-a","podName":"db-0"},"destination":{"namespace":"team-a","podName":"web-1"}}`)
	if !MatchFlowJSON(same, f) {
		t.Fatal("flow to team-a/web-1 should match")
	}
}
