// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
// Package tetragon reads the JSON export file of a Tetragon agent running
// beside Netra: process exec/exit and file access events. It is read-only (it
// never configures Tetragon or enforces anything), it is off unless a path is
// configured, and everything in the file is treated as untrusted input.
//
// Only an allow-list of fields is decoded. Arguments, environment, working
// directory and every other argument of a hooked function are never read into a
// value, so they cannot be stored or reported.
package tetragon

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/zyvorai/netra/internal/models"
)

// Event types.
const (
	TypeExec = "exec"
	TypeExit = "exit"
	TypeFile = "file"
)

type wireProcess struct {
	PID    uint32 `json:"pid"`
	UID    uint32 `json:"uid"`
	Binary string `json:"binary"`
	Pod    *struct {
		Namespace    string `json:"namespace"`
		Name         string `json:"name"`
		Workload     string `json:"workload"`
		WorkloadKind string `json:"workload_kind"`
		Container    struct {
			ID string `json:"id"`
		} `json:"container"`
	} `json:"pod"`
	Docker string `json:"docker"`
}

type wireFile struct {
	Path string `json:"path"`
}

type wireEvent struct {
	Process  *wireProcess `json:"process"`
	Function string       `json:"function_name"`
	Args     []struct {
		File *wireFile `json:"file_arg"`
		Path *wireFile `json:"path_arg"`
	} `json:"args"`
}

type wireLine struct {
	Exec   *wireEvent `json:"process_exec"`
	Exit   *wireEvent `json:"process_exit"`
	Kprobe *wireEvent `json:"process_kprobe"`
	LSM    *wireEvent `json:"process_lsm"`
	Time   string     `json:"time"`
}

// result says what became of a line.
type result int

const (
	parsed    result = iota
	ignored          // valid JSON of a kind Netra does not ingest
	malformed        // not a JSON object of the expected shape
)

func parseLine(line []byte) (models.TetragonEvent, result) {
	var w wireLine
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' || json.Unmarshal(line, &w) != nil {
		return models.TetragonEvent{}, malformed
	}
	var ev *wireEvent
	var typ string
	switch {
	case w.Exec != nil:
		ev, typ = w.Exec, TypeExec
	case w.Exit != nil:
		ev, typ = w.Exit, TypeExit
	case w.Kprobe != nil:
		ev, typ = w.Kprobe, TypeFile
	case w.LSM != nil:
		ev, typ = w.LSM, TypeFile
	default:
		return models.TetragonEvent{}, ignored
	}
	if ev.Process == nil {
		return models.TetragonEvent{}, malformed
	}
	out := models.TetragonEvent{
		Type: typ, PID: ev.Process.PID, UID: ev.Process.UID,
		Binary:      clean(ev.Process.Binary, 256),
		ContainerID: containerID(ev.Process.Docker),
	}
	if t, err := time.Parse(time.RFC3339Nano, w.Time); err == nil {
		out.Time = t.UTC()
	}
	if p := ev.Process.Pod; p != nil {
		out.Namespace, out.Pod = clean(p.Namespace, 253), clean(p.Name, 253)
		out.WorkloadName, out.WorkloadKind = clean(p.Workload, 253), clean(p.WorkloadKind, 63)
		if id := containerID(p.Container.ID); id != "" {
			out.ContainerID = id
		}
	}
	if typ == TypeFile {
		for _, a := range ev.Args {
			f := a.File
			if f == nil {
				f = a.Path
			}
			if f != nil && f.Path != "" {
				out.Path = clean(f.Path, 512)
				break
			}
		}
		// A hook on something other than a file (a socket, a capability) is not
		// ingested: flows already describe the network.
		if out.Path == "" {
			return models.TetragonEvent{}, ignored
		}
		out.Function = clean(ev.Function, 128)
	}
	return out, parsed
}

// clean bounds a string from the file and drops control, format and invalid
// characters, so it cannot forge terminal output or a metrics line.
func clean(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > max {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// containerID keeps the hex id of "containerd://<id>" or a bare id.
func containerID(s string) string {
	if i := strings.LastIndex(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if len(s) < 12 {
		return ""
	}
	if len(s) > 64 {
		s = s[:64]
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return s
}
