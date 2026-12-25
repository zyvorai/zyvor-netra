// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/store"
)

func TestStartFlowExport(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var wg sync.WaitGroup
	if startFlowExport(context.Background(), log, st, &wg) != nil || st.FlowExportStats() != nil {
		t.Fatal("flow export must be off by default")
	}

	got := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			return
		}
		b, _ := io.ReadAll(zr)
		got <- string(b)
	}))
	defer srv.Close()
	t.Setenv("NETRA_FLOW_EXPORT_CLICKHOUSE_URL", srv.URL)
	t.Setenv("NETRA_FLOW_EXPORT_INTERVAL", "10ms")
	stop := startFlowExport(context.Background(), log, st, &wg)
	if stop == nil {
		t.Fatal("not started")
	}
	defer wg.Wait()
	defer stop()

	// The first report is a baseline; the second is a delta.
	for _, packets := range []uint64{1, 5} {
		st.Report(models.AgentReport{Node: "n1", ObservedAt: time.Now().UTC(), Stats: []models.DestinationStat{
			{Namespace: "shop", Pod: "api", DestinationIP: "10.0.0.9", Port: 3306, Protocol: "tcp", Packets: packets},
		}})
	}
	select {
	case body := <-got:
		if !strings.Contains(body, `"peer":"10.0.0.9"`) || !strings.Contains(body, `"packets":4`) {
			t.Fatalf("body %s", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing exported")
	}
	if st.FlowCount() != 1 {
		t.Fatalf("local history lost the delta: %d", st.FlowCount())
	}
}

func TestFlowExportBadConfig(t *testing.T) {
	t.Setenv("NETRA_FLOW_EXPORT_OTLP_ENDPOINT", "http://collector:4318")
	t.Setenv("NETRA_FLOW_EXPORT_OTLP_INSECURE_SKIP_VERIFY", "yes please")
	if _, err := buildFlowExport(slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("bad bool accepted")
	}
}
