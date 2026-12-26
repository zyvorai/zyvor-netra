// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package store

import (
	"time"

	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/netdiag"
	"github.com/zyvorai/netra/internal/tuning"
)

const (
	tuningSampleMinInterval = 10 * time.Second
	tuningSampleMaxAge      = time.Hour
	tuningSampleMaxEntries  = 360
)

func (s *Store) appendTuningSampleLocked(r models.AgentReport) {
	if r.Tuning == nil && r.NetDiag == nil {
		delete(s.tuningSamples, r.Node)
		return
	}
	if s.tuningSamples == nil {
		s.tuningSamples = map[string][]models.TuningSample{}
	}
	x := tuning.Sample(r)
	// The network diagnostics counters share these windows (internal/netdiag).
	if r.NetDiag != nil {
		for k, v := range r.NetDiag.Counters {
			x.Counters[netdiag.SamplePrefix+k] = v
		}
	}
	items := s.tuningSamples[r.Node]
	if n := len(items); n > 0 && items[n-1].AgentStartedAt.Equal(x.AgentStartedAt) && x.At.Sub(items[n-1].At) < tuningSampleMinInterval {
		return
	}
	items = append(items, x)
	first := 0
	for first < len(items) && items[first].At.Before(x.At.Add(-tuningSampleMaxAge)) {
		first++
	}
	if len(items)-first > tuningSampleMaxEntries {
		first = len(items) - tuningSampleMaxEntries
	}
	if first > 0 {
		items = append([]models.TuningSample(nil), items[first:]...)
	}
	s.tuningSamples[r.Node] = items
}

// TuningSamples returns a node's stored counter samples no older than window
// before the newest one, oldest first, from the newest agent process only.
func (s *Store) TuningSamples(node string, window time.Duration) []models.TuningSample {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := s.tuningSamples[node]
	if len(items) == 0 {
		return nil
	}
	end := items[len(items)-1]
	first := len(items) - 1
	for first > 0 && items[first-1].AgentStartedAt.Equal(end.AgentStartedAt) && end.At.Sub(items[first-1].At) <= window {
		first--
	}
	return append([]models.TuningSample(nil), items[first:]...)
}
