// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package tetragon

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const execLine = `{"process_exec":{"process":{"pid":42,"uid":0,"binary":"/usr/bin/curl","arguments":"-H Authorization:SECRET","cwd":"/SECRET","pod":{"namespace":"shop","name":"api-1","workload":"api","workload_kind":"Deployment","container":{"id":"containerd://0123456789abcdef0123"}}}},"time":"2026-12-25T10:00:00.5Z"}`
const fileLine = `{"process_kprobe":{"process":{"pid":7,"binary":"/bin/cat"},"function_name":"security_file_permission","args":[{"file_arg":{"path":"/etc/shadow"}},{"string_arg":"SECRET"}]},"time":"2026-12-25T10:00:01Z"}`

func write(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func TestReaderFollowsAndKeepsOnlyAllowedFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tetragon.log")
	write(t, path, execLine+"\n") // history, not replayed
	r := NewReader(path)
	if err := r.Poll(); err != nil {
		t.Fatal(err)
	}
	write(t, path, execLine+"\n"+fileLine[:40])
	_ = r.Poll()
	write(t, path, fileLine[40:]+"\nnot json\n{\"process_loader\":{}}\n{\"process_exec\":{}}\n")
	_ = r.Poll()
	s := r.Summary(nil)
	if s.Exec != 1 || s.File != 1 || s.Malformed != 2 || s.Ignored != 1 || len(s.Events) != 2 {
		t.Fatalf("summary = %+v", s)
	}
	e := s.Events[0]
	if e.Namespace != "shop" || e.Pod != "api-1" || e.PID != 42 || e.ContainerID != "0123456789abcdef0123" || e.Time.IsZero() {
		t.Fatalf("exec = %+v", e)
	}
	if s.Events[1].Path != "/etc/shadow" || s.Events[1].Function != "security_file_permission" {
		t.Fatalf("file = %+v", s.Events[1])
	}
	if b, _ := json.Marshal(s); strings.Contains(string(b), "SECRET") {
		t.Fatalf("arguments leaked: %s", b)
	}
	// Truncation restarts from the top.
	if err := os.WriteFile(path, []byte(fileLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = r.Poll()
	if got := r.Summary(nil).File; got != 2 {
		t.Fatalf("after truncation file = %d", got)
	}
}

func TestReaderIsBoundedAgainstHostileInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tetragon.log")
	write(t, path, "")
	r := NewReader(path)
	_ = r.Poll()
	write(t, path, strings.Repeat("x", 3*maxLine)+"\n")
	for i := 0; i < 1000; i++ {
		write(t, path, fmt.Sprintf(`{"process_exec":{"process":{"pid":%d,"binary":"/a\u001b[31m\n%s"}}}`+"\n", i, strings.Repeat("b", 1000)))
	}
	if err := r.Poll(); err != nil {
		t.Fatal(err)
	}
	s := r.Summary(nil)
	if s.Oversize != 1 || s.Exec != 1000 || len(s.Events) != maxEvents || s.Events[maxEvents-1].PID != 999 {
		t.Fatalf("oversize=%d exec=%d kept=%d", s.Oversize, s.Exec, len(s.Events))
	}
	if b := s.Events[0].Binary; len(b) > 256 || strings.ContainsAny(b, "\x1b\n") {
		t.Fatalf("binary not cleaned: %q", b)
	}
	write(t, path, strings.Repeat(execLine+"\n", maxPollRead/len(execLine)+1000))
	_ = r.Poll()
	if r.Summary(nil).SkippedBytes == 0 || len(r.partial) > maxLine {
		t.Fatal("backlog was not bounded")
	}
}

func TestReaderRefusesNonRegularFiles(t *testing.T) {
	if err := NewReader(t.TempDir()).Poll(); err == nil {
		t.Fatal("a directory was accepted")
	}
	if err := NewReader(filepath.Join(t.TempDir(), "missing")).Poll(); err == nil {
		t.Fatal("a missing file was accepted")
	}
}
