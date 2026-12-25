// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/zyvorai/netra/internal/api"
	"github.com/zyvorai/netra/internal/kube"
	"github.com/zyvorai/netra/internal/leaseddeny"
	"github.com/zyvorai/netra/internal/store"
)

// startLeasedDeny runs the LeasedDeny controller when
// NETRA_LEASEDDENY_ENABLED=true. Leader-only in HA mode: it writes rules.
// It returns nil when off.
func startLeasedDeny(ctx context.Context, log *slog.Logger, k *kube.Client, st *store.Store, srv *api.Server, wg *sync.WaitGroup) func() {
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("NETRA_LEASEDDENY_ENABLED")), "true") {
		return nil
	}
	c := &leaseddeny.Controller{
		Log: log, Cluster: k, Store: st, Granter: srv,
		AllowBreakGlass: strings.EqualFold(strings.TrimSpace(os.Getenv("NETRA_LEASEDDENY_ALLOW_BREAK_GLASS")), "true"),
		Interval:        envDuration("NETRA_LEASEDDENY_INTERVAL", 5*time.Second),
	}
	if !st.Persistent() {
		log.Warn("leaseddeny: no NETRA_STATE_FILE; a restart drops every LeasedDeny rule and it is not granted again")
	}
	lctx, cancel := context.WithCancel(ctx)
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Info("leaseddeny controller started", "interval", c.Interval, "allowBreakGlass", c.AllowBreakGlass)
		c.Run(lctx)
	}()
	return cancel
}
