// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Running `netractl install` again must not replace the keys: the chart keeps
// them, so netractl passes only the ones the operator asked for.
func TestInstallPassesOnlyGivenKeys(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as helm")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "args")
	helm := "#!/bin/sh\nprintf '%s\\n' \"$@\" >\"" + log + "\"\n"
	if err := os.WriteFile(filepath.Join(dir, "helm"), []byte(helm), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	run := func(args ...string) string {
		t.Helper()
		if err := installCmd(append([]string{"--chart", dir, "--skip-cli"}, args...)); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	if got := run(); strings.Contains(got, "auth.") {
		t.Fatalf("install without key flags passed keys to helm:\n%s", got)
	}
	got := run("--api-key", "a1", "--agent-key", "b2")
	for _, want := range []string{"auth.apiKey=a1", "auth.agentKey=b2"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in:\n%s", want, got)
		}
	}
}
