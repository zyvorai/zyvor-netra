// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package flowlog

// Exporter receives every new delta in addition to local history.
//
// Enqueue is called on the agent-report path while the store lock is held, so
// it must return at once: no I/O, no waiting. It must not modify recs.
type Exporter interface {
	Enqueue(recs []Record)
	Stats() []ExportStats
}

// ExportStats is one destination's delivery counters since it started.
type ExportStats struct {
	Sink             string
	Queued           int
	Sent             uint64
	DroppedQueueFull uint64
	DroppedFailed    uint64
	DroppedShutdown  uint64
	SendErrors       uint64
}

// SetExporter attaches or (with nil) detaches the exporter.
func (l *Log) SetExporter(e Exporter) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.exporter = e
}

// ExportStats is nil when no exporter is attached.
func (l *Log) ExportStats() []ExportStats {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	e := l.exporter
	l.mu.Unlock()
	if e == nil {
		return nil
	}
	return e.Stats()
}
