// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package workloadobs

import "testing"

func TestParseDefinitionsRejectsNaNTarget(t *testing.T) {
	_, err := ParseDefinitions(`[{"name":"a","sli":"http_5xx","targetPct":"NaN","window":"30d"}]`)
	if err == nil {
		t.Fatal("targetPct NaN was accepted; every burn-rate comparison against it is false")
	}
}
