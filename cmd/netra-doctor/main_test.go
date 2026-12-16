// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/doctor"
)

// The binary's own behaviour (flags, report format, exit code) is what a
// preflight script depends on, so the test re-executes the test binary as
// netra-doctor against an empty -root rather than calling main in process.
func TestMain(m *testing.M) {
	if os.Getenv("NETRA_DOCTOR_CHILD") == "1" {
		args := []string{os.Args[0]}
		for i, a := range os.Args {
			if a == "--" {
				args = append(args, os.Args[i+1:]...)
				break
			}
		}
		os.Args = args
		main()
		return
	}
	os.Exit(m.Run())
}

func runDoctor(t *testing.T, args ...string) (stdout string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"--"}, args...)...)
	cmd.Env = append(os.Environ(), "NETRA_DOCTOR_CHILD=1")
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return out.String(), 0
	case errors.As(err, &ee):
		return out.String(), ee.ExitCode()
	default:
		t.Fatalf("run: %v", err)
		return "", -1
	}
}

func TestJSONReportMatchesExitCode(t *testing.T) {
	root := t.TempDir() // an empty filesystem root: nothing a Netra host needs exists
	out, code := runDoctor(t, "-json", "-root", root)
	var r doctor.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("-json output is not a doctor.Report: %v\n%s", err, out)
	}
	if len(r.Checks) == 0 {
		t.Fatal("report has no checks")
	}
	if r.Summary.Fail > 0 && code != 2 {
		t.Fatalf("%d failing checks but exit code %d, want 2", r.Summary.Fail, code)
	}
	if r.Summary.Fail == 0 && code != 0 {
		t.Fatalf("no failing checks but exit code %d", code)
	}
}

func TestHumanOutputListsChecksAndSummary(t *testing.T) {
	out, _ := runDoctor(t, "-root", t.TempDir())
	if !strings.HasPrefix(out, "Netra host readiness\n") {
		t.Fatalf("missing header: %q", out)
	}
	if !strings.Contains(out, "summary: pass=") {
		t.Fatalf("missing summary line: %q", out)
	}
}

func TestEmptyHelper(t *testing.T) {
	if empty("", "x") != "x" || empty("v", "x") != "v" {
		t.Fatal("empty() fallback wrong")
	}
}
