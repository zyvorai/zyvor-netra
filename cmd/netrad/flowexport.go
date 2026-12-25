// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/zyvorai/netra/internal/flowsink"
	"github.com/zyvorai/netra/internal/pushfeed"
	"github.com/zyvorai/netra/internal/store"
)

// startFlowExport streams flow-history deltas to an OTLP collector and/or
// ClickHouse when their URL is set. Off by default, fail-fast on a bad config,
// leader-only in HA like the other sinks. See docs/flow-stream-export.md.
func startFlowExport(ctx context.Context, log *slog.Logger, st *store.Store, wg *sync.WaitGroup) func() {
	if st == nil || wg == nil {
		return nil
	}
	exp, err := buildFlowExport(log)
	if err != nil {
		log.Error("flow export config", "error", err)
		os.Exit(1)
	}
	if exp == nil {
		return nil
	}
	st.SetFlowExporter(exp)
	fctx, cancel := context.WithCancel(ctx)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for _, s := range exp.Stats() {
			log.Info("flow export started", "sink", s.Sink)
		}
		exp.Run(fctx)
	}()
	return cancel
}

// buildFlowExport returns nil, nil when no destination is configured. Errors
// never include a setting's value: several of them are credentials.
func buildFlowExport(log *slog.Logger) (*flowsink.Exporter, error) {
	var dests []*flowsink.Destination
	tlsFor := func(prefix string) (flowsink.TLSConfig, error) {
		c := flowsink.TLSConfig{CAFile: strings.TrimSpace(os.Getenv(prefix + "_CA_FILE"))}
		if v := strings.TrimSpace(os.Getenv(prefix + "_INSECURE_SKIP_VERIFY")); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return c, fmt.Errorf("%s_INSECURE_SKIP_VERIFY must be true or false", prefix)
			}
			c.InsecureSkipVerify = b
		}
		return c, nil
	}
	if endpoint := strings.TrimSpace(os.Getenv("NETRA_FLOW_EXPORT_OTLP_ENDPOINT")); endpoint != "" {
		headers, err := pushfeed.ParseKeyValues(os.Getenv("NETRA_FLOW_EXPORT_OTLP_HEADERS"), "NETRA_FLOW_EXPORT_OTLP_HEADERS")
		if err != nil {
			return nil, err
		}
		tc, err := tlsFor("NETRA_FLOW_EXPORT_OTLP")
		if err != nil {
			return nil, err
		}
		d, err := flowsink.NewOTLP(flowsink.OTLPConfig{Endpoint: endpoint, Headers: headers, TLS: tc})
		if err != nil {
			return nil, err
		}
		dests = append(dests, d)
	}
	if url := strings.TrimSpace(os.Getenv("NETRA_FLOW_EXPORT_CLICKHOUSE_URL")); url != "" {
		tc, err := tlsFor("NETRA_FLOW_EXPORT_CLICKHOUSE")
		if err != nil {
			return nil, err
		}
		d, err := flowsink.NewClickHouse(flowsink.ClickHouseConfig{
			URL:      url,
			Database: strings.TrimSpace(os.Getenv("NETRA_FLOW_EXPORT_CLICKHOUSE_DATABASE")),
			Table:    strings.TrimSpace(os.Getenv("NETRA_FLOW_EXPORT_CLICKHOUSE_TABLE")),
			User:     os.Getenv("NETRA_FLOW_EXPORT_CLICKHOUSE_USER"),
			Password: os.Getenv("NETRA_FLOW_EXPORT_CLICKHOUSE_PASSWORD"),
			TLS:      tc,
		})
		if err != nil {
			return nil, err
		}
		dests = append(dests, d)
	}
	if len(dests) == 0 {
		return nil, nil
	}
	return flowsink.New(flowsink.Options{
		Queue:    envInt("NETRA_FLOW_EXPORT_QUEUE", flowsink.DefaultQueue),
		Batch:    envInt("NETRA_FLOW_EXPORT_BATCH", flowsink.DefaultBatch),
		Interval: envDuration("NETRA_FLOW_EXPORT_INTERVAL", flowsink.DefaultInterval),
		Timeout:  envDuration("NETRA_FLOW_EXPORT_TIMEOUT", flowsink.DefaultTimeout),
	}, log, dests...)
}
