// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agent

import (
	"strings"

	"github.com/zyvorai/netra/internal/models"
)

// readTetragon returns nil when NETRA_TETRAGON_EXPORT is unset. It polls the
// export on the report tick, so no goroutine or queue can grow.
func (a *Agent) readTetragon() *models.TetragonSummary {
	if a.tetragon == nil {
		return nil
	}
	if err := a.tetragon.Poll(); err != nil {
		return &models.TetragonSummary{Unavailable: err.Error()}
	}
	out := a.tetragon.Summary(tetragonIdentity(a.workloadSnapshot()))
	return &out
}

// tetragonIdentity fills an event's workload from Netra's own cgroup inventory,
// matched by container id, when Tetragon did not say which pod it was.
func tetragonIdentity(workloads []models.WorkloadIdentity) func(*models.TetragonEvent) {
	return func(e *models.TetragonEvent) {
		if e.Pod != "" || e.ContainerID == "" {
			return
		}
		for _, w := range workloads {
			// Tetragon may truncate the id.
			if w.ContainerID != "" && strings.HasPrefix(w.ContainerID, e.ContainerID) {
				e.Namespace, e.Pod, e.WorkloadKind, e.WorkloadName = w.Namespace, w.Pod, w.WorkloadKind, w.WorkloadName
				return
			}
		}
	}
}
