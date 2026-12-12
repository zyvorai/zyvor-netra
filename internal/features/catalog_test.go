// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package features

import "testing"

func TestCatalogIDsUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range Catalog() {
		if f.ID == "" || f.HelmSet == "" {
			t.Fatalf("incomplete feature: %+v", f)
		}
		if seen[f.ID] {
			t.Fatalf("duplicate id %s", f.ID)
		}
		seen[f.ID] = true
	}
}

func TestByID(t *testing.T) {
	if ByID("dns-detect") == nil {
		t.Fatal("expected dns-detect")
	}
	if ByID("nope") != nil {
		t.Fatal("expected nil")
	}
}

func TestHelmSetPair(t *testing.T) {
	s, err := HelmSetPair("dns-detect", true)
	if err != nil || s != "dnsdetect.enabled=true" {
		t.Fatalf("got %q err=%v", s, err)
	}
	s, err = HelmSetPair("tlsfp", false)
	if err != nil || s != "agent.tlsfp=off" {
		t.Fatalf("tlsfp off: %q err=%v", s, err)
	}
}

func TestEnvPatchValue(t *testing.T) {
	f := ByID("dns-detect")
	v, err := EnvPatchValue(*f, true)
	if err != nil || v != "true" {
		t.Fatalf("got %q err=%v", v, err)
	}
	v, err = EnvPatchValue(*ByID("tlsfp"), false)
	if err != nil || v != "off" {
		t.Fatalf("tlsfp off: %q err=%v", v, err)
	}
}

func TestEvalEnvSemantics(t *testing.T) {
	cases := []struct {
		id, val   string
		set       bool
		wantOn    bool
		wantKnown bool
	}{
		{"dns-detect", "true", true, true, true},
		{"dns-detect", " TRUE ", true, true, true},
		{"dns-detect", "false", true, false, true},
		{"dns-detect", "", false, false, true},
		{"ai", "https://llm.internal/v1", true, true, true},
		{"ai", "", false, false, true},
		{"tlsfp", "", false, true, true},
		{"tlsfp", "auto", true, true, true},
		{"tlsfp", "required", true, true, true},
		{"tlsfp", "off", true, false, true},
		{"tlsfp", "0", true, false, true},
		// The controller turns Hubble on unless it is explicitly "false";
		// the features page must agree with it.
		{"hubble", "", false, true, true},
		{"hubble", "true", true, true, true},
		{"hubble", "false", true, false, true},
		{"hubble", " False ", true, false, true},
		{"agent", "", false, false, false},
	}
	for _, c := range cases {
		f := ByID(c.id)
		if f.EnvKey != "" {
			if c.set {
				t.Setenv(f.EnvKey, c.val)
			} else {
				t.Setenv(f.EnvKey, "")
			}
		}
		on, known := EvalEnv(*f)
		if on != c.wantOn || known != c.wantKnown {
			t.Errorf("%s=%q: got on=%v known=%v, want on=%v known=%v", c.id, c.val, on, known, c.wantOn, c.wantKnown)
		}
	}
}

func TestEnvPatchRoundTripsThroughEvalEnv(t *testing.T) {
	for _, f := range Catalog() {
		if f.EnvKey == "" {
			if _, err := EnvPatchValue(f, true); err == nil {
				t.Errorf("%s has no env key; patching should be refused", f.ID)
			}
			continue
		}
		for _, want := range []bool{true, false} {
			v, err := EnvPatchValue(f, want)
			if err != nil {
				t.Fatalf("%s: %v", f.ID, err)
			}
			t.Setenv(f.EnvKey, v)
			got, _ := EvalEnv(f)
			if got != want {
				t.Errorf("%s: patching to %v wrote %q, which evaluates as %v", f.ID, want, v, got)
			}
		}
	}
}

func TestFromEnvAndEnrichAgent(t *testing.T) {
	for _, f := range Catalog() {
		if f.EnvKey != "" {
			t.Setenv(f.EnvKey, "")
		}
	}
	t.Setenv("NETRA_DNSDETECT_ENABLED", "true")
	st := FromEnv()
	if len(st) != len(Catalog()) {
		t.Fatalf("got %d statuses for %d features", len(st), len(Catalog()))
	}
	by := map[string]Status{}
	for _, s := range st {
		by[s.ID] = s
	}
	if !by["dns-detect"].Enabled || by["dns-detect"].Source != "env" {
		t.Errorf("dns-detect: %+v", by["dns-detect"])
	}
	if by["scan-detect"].Enabled {
		t.Errorf("scan-detect should be off when unset")
	}
	if !by["hubble"].Enabled {
		t.Errorf("hubble is on when unset, as the controller treats it")
	}
	if a := by["agent"]; a.Source != "unknown" || a.Enabled || a.Note == "" {
		t.Errorf("agent before enrichment: %+v", a)
	}

	for _, c := range []struct {
		rep, stale int
		on         bool
		note       string
	}{
		{0, 0, false, "No agents reporting; enable with netractl features enable agent"},
		{3, 0, true, "3 agents reporting"},
		{3, 1, true, "3 reporting (1 stale)"},
	} {
		got := EnrichAgent(FromEnv(), c.rep, c.stale)
		for _, s := range got {
			if s.ID != "agent" {
				continue
			}
			if s.Source != "agents" || s.Enabled != c.on || s.Note != c.note {
				t.Errorf("rep=%d stale=%d: %+v", c.rep, c.stale, s)
			}
		}
	}
}

func TestHelmSetPairUnknownAndDisable(t *testing.T) {
	if _, err := HelmSetPair("nope", true); err == nil {
		t.Fatal("unknown feature must error")
	}
	if s, _ := HelmSetPair("tlsfp", true); s != "agent.tlsfp=auto" {
		t.Errorf("tlsfp on: %q", s)
	}
	if s, _ := HelmSetPair("cilium", false); s != "cilium.enabled=false" {
		t.Errorf("cilium off: %q", s)
	}
}
