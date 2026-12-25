// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"fmt"
	"io"

	"github.com/zyvorai/netra/internal/flowlog"
)

// writeFlowExportMetrics writes nothing while flow export is off. The only
// labels are the fixed sink and result names.
func writeFlowExportMetrics(w io.Writer, stats []flowlog.ExportStats) {
	if len(stats) == 0 {
		return
	}
	fmt.Fprint(w, "# HELP netra_flow_export_records_total Flow records streamed to external stores, by outcome.\n# TYPE netra_flow_export_records_total counter\n")
	for _, s := range stats {
		for _, r := range []struct {
			name  string
			value uint64
		}{
			{"sent", s.Sent},
			{"dropped_queue_full", s.DroppedQueueFull},
			{"dropped_send_failed", s.DroppedFailed},
			{"dropped_shutdown", s.DroppedShutdown},
		} {
			fmt.Fprintf(w, "netra_flow_export_records_total{sink=%q,result=%q} %d\n", s.Sink, r.name, r.value)
		}
	}
	fmt.Fprint(w, "# HELP netra_flow_export_send_errors_total Failed flow export requests, including ones later retried.\n# TYPE netra_flow_export_send_errors_total counter\n")
	for _, s := range stats {
		fmt.Fprintf(w, "netra_flow_export_send_errors_total{sink=%q} %d\n", s.Sink, s.SendErrors)
	}
	fmt.Fprint(w, "# HELP netra_flow_export_queue_records Flow records waiting to be sent.\n# TYPE netra_flow_export_queue_records gauge\n")
	for _, s := range stats {
		fmt.Fprintf(w, "netra_flow_export_queue_records{sink=%q} %d\n", s.Sink, s.Queued)
	}
}
