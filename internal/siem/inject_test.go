// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package siem

import (
	"strings"
	"testing"
	"time"
)

// CEF separates extension pairs by spaces, so an unescaped "=" in a value
// lets event text (an actor or target name) forge extra fields.
func TestCEFExtensionEscapesEquals(t *testing.T) {
	r := Record{Class: "audit", At: time.Unix(1, 0), Actor: "bob cs1=forged dhost=victim"}
	line := FormatCEFLine(r)
	_, ext, _ := strings.Cut(strings.SplitN(line, "|", 8)[7], "")
	if strings.Contains(ext, "bob cs1=forged") || strings.Contains(ext, " dhost=victim") {
		t.Fatalf("value forged extension fields: %s", line)
	}
	if !strings.Contains(ext, `suser=bob cs1\=forged dhost\=victim`) {
		t.Fatalf("equals sign not escaped: %s", line)
	}
}

// A node name with a newline or space must not split the syslog record or
// shift the header fields.
func TestSyslogHostCannotSplitRecord(t *testing.T) {
	r := Record{Class: "block", At: time.Unix(1, 0), Node: "n1\n<13>1 2026-01-01T00:00:00Z evil netra - - - forged", Message: "m"}
	line := FormatSyslogLine(r)
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("line break in syslog record: %q", line)
	}
	fields := strings.Fields(line)
	if len(fields) < 4 || fields[3] != "netra" {
		t.Fatalf("host spilled into the header, APP-NAME not in place: %q", line)
	}
}
