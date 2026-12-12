package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func captureWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

func TestEnvDuration(t *testing.T) {
	buf := captureWarnings(t)
	t.Setenv("X_DUR", "")
	if got := envDuration("X_DUR", 7*time.Second); got != 7*time.Second || buf.Len() != 0 {
		t.Fatalf("unset: %v %q", got, buf)
	}
	t.Setenv("X_DUR", " 45s ")
	if got := envDuration("X_DUR", time.Second); got != 45*time.Second {
		t.Fatalf("got %v", got)
	}
	// A number without a unit is the usual mistake; it must be reported, not
	// dropped without a trace.
	t.Setenv("X_DUR", "30")
	if got := envDuration("X_DUR", 9*time.Second); got != 9*time.Second {
		t.Fatalf("got %v", got)
	}
	if !strings.Contains(buf.String(), "X_DUR") || !strings.Contains(buf.String(), "unit") {
		t.Fatalf("no warning naming the variable: %q", buf)
	}
}

func TestNumericEnvFallBackAndWarn(t *testing.T) {
	buf := captureWarnings(t)
	t.Setenv("X_N", "12")
	if envInt("X_N", 1) != 12 || envUint64("X_N", 1) != 12 || envUint32("X_N", 1) != 12 || envFloat("X_N", 1) != 12 {
		t.Fatal("valid values not read")
	}
	if buf.Len() != 0 {
		t.Fatalf("warned on valid input: %q", buf)
	}
	t.Setenv("X_N", "twelve")
	if envInt("X_N", 5) != 5 || envUint64("X_N", 6) != 6 || envUint32("X_N", 7) != 7 || envFloat("X_N", 8) != 8 {
		t.Fatal("defaults not returned")
	}
	if n := strings.Count(buf.String(), "X_N"); n != 4 {
		t.Fatalf("want 4 warnings, got %d: %q", n, buf)
	}
	t.Setenv("X_N", "99999999999") // does not fit 32 bits
	if envUint32("X_N", 3) != 3 {
		t.Fatal("overflow must fall back")
	}
}

func TestDetectorsAreOffUnlessEnabledAndReadTheirInterval(t *testing.T) {
	captureWarnings(t)
	t.Setenv("NETRA_DNSDETECT_ENABLED", "")
	t.Setenv("NETRA_SCANDETECT_ENABLED", "")
	if d, _, on := buildDNSDetect(); d != nil || on {
		t.Fatal("dns detect must be off when unset")
	}
	if d, _, on := buildScanDetect(); d != nil || on {
		t.Fatal("scan detect must be off when unset")
	}
	t.Setenv("NETRA_DNSDETECT_ENABLED", " TRUE ")
	t.Setenv("NETRA_DNSDETECT_INTERVAL", "90s")
	t.Setenv("NETRA_SCANDETECT_ENABLED", "true")
	if d, iv, on := buildDNSDetect(); d == nil || !on || iv != 90*time.Second {
		t.Fatalf("dns: %v %v %v", d, iv, on)
	}
	if d, iv, on := buildScanDetect(); d == nil || !on || iv != 30*time.Second {
		t.Fatalf("scan: %v %v %v", d, iv, on)
	}
	// A mistyped interval keeps the detector on at its default rate.
	t.Setenv("NETRA_SCANDETECT_INTERVAL", "45")
	if _, iv, on := buildScanDetect(); !on || iv != 30*time.Second {
		t.Fatalf("bad interval: %v %v", iv, on)
	}
}

func TestFloodTrackerIsOnUnlessDisabled(t *testing.T) {
	t.Setenv("NETRA_FLOODDETECT_ENABLED", "")
	if tr, _ := buildFloodTracker(); tr == nil {
		t.Fatal("flood tracker is on by default")
	}
	t.Setenv("NETRA_FLOODDETECT_ENABLED", "False")
	if tr, _ := buildFloodTracker(); tr != nil {
		t.Fatal("flood tracker must turn off")
	}
}
