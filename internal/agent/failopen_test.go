// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package agent

import (
	"log/slog"
	"reflect"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/models"
)

func flag(t *testing.T, f *fakeMaps, name string) uint32 {
	t.Helper()
	v, ok := f.get(name).data[uint32(0)].(uint32)
	if !ok {
		t.Fatalf("%s[0] not written", name)
	}
	return v
}

// The failsafe must switch off what does not follow the global mode too: both
// netpol engines, the XDP shield and the connection-rate caps. A later netpol
// default-deny lease expiry must not switch netpol back on from the old config.
func TestFailOpenSwitchesEveryDroppingControlOff(t *testing.T) {
	f := newFakeMaps()
	a := newOrderAgent(f)
	a.log = slog.New(slog.DiscardHandler)
	until := time.Now().Add(time.Minute)
	cfg := models.EBPFFastPathConfig{Mode: "enforce", EnforceUntil: &until, NetPolEnabled: true, NetPolV2Enabled: true,
		Shield: &models.ShieldConfig{Mode: "enforce", Generation: 2, ProtectAll: true}}
	if err := a.applyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if err := a.applyNetPolV2(cfg); err != nil {
		t.Fatal(err)
	}
	if err := f.get("conn_rate_limits").Put(uint64(7), uint32(1)); err != nil {
		t.Fatal(err)
	}
	a.lastRevision, a.netpolExpires = 5, time.Now().Add(time.Second)

	a.failOpen()

	for _, name := range []string{"config_map", "netpol_enabled", "netpol_v2_enabled"} {
		if got := flag(t, f, name); got != 0 {
			t.Errorf("%s = %d, want 0", name, got)
		}
	}
	if n := len(f.get("conn_rate_limits").data); n != 0 {
		t.Errorf("%d connection-rate caps left", n)
	}
	if got := shieldMode(t, f); got != 0 {
		t.Errorf("shield mode = %d, want 0", got)
	}
	if a.lastRevision != 0 {
		t.Error("revision not forgotten: the config would not be re-applied")
	}
	a.expireDefaultDeny(time.Now().Add(time.Hour))
	if got := flag(t, f, "netpol_v2_enabled"); got != 0 {
		t.Error("default-deny expiry switched netpol v2 back on")
	}

	// The controller comes back with the same revision: everything returns.
	if err := a.applyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if shieldMode(t, f) != 2 || flag(t, f, "netpol_enabled") != 1 {
		t.Error("controls not restored by the next apply")
	}
}

func shieldMode(t *testing.T, f *fakeMaps) uint64 {
	t.Helper()
	v, ok := f.get("shield_cfg").data[uint32(0)]
	if !ok {
		t.Fatal("shield_cfg not written")
	}
	return reflect.ValueOf(v).FieldByName("Mode").Uint()
}
