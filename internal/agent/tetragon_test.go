// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agent

import (
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

func TestTetragonOffByDefaultAndEnrichedByContainer(t *testing.T) {
	if (&Agent{}).readTetragon() != nil {
		t.Fatal("tetragon must be off unless configured")
	}
	enrich := tetragonIdentity([]models.WorkloadIdentity{{Namespace: "shop", Pod: "api-1", ContainerID: "0123456789abcdef0123456789"}})
	e := models.TetragonEvent{ContainerID: "0123456789abcdef"}
	enrich(&e)
	if e.Namespace != "shop" || e.Pod != "api-1" {
		t.Fatalf("event = %+v", e)
	}
}
