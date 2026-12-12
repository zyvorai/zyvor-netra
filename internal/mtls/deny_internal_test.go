// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// reqWithSerial is a request whose verified client certificate has this serial.
func reqWithSerial(serial int64) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{SerialNumber: big.NewInt(serial)}}}}
	return r
}

func writeDeny(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "deny.txt")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseSerialLine(t *testing.T) {
	cases := []struct {
		line string
		want []string // serial keys: lowercase hex, no leading zeros
	}{
		{"1f", []string{"1f"}},
		{"1F", []string{"1f"}},
		{"0x1F", []string{"1f"}},
		{"0X1F", []string{"1f"}},
		{"00ff", []string{"ff"}},
		{"1f:2e:3d", []string{"1f2e3d"}},
		{"serial=0A1B", []string{"a1b"}},
		{"  SERIAL=0a:1b  ", []string{"a1b"}},
		// Digits only are valid as hex and as decimal: both are denied.
		{"255", []string{"255", "ff"}},
		{"10", []string{"10", "a"}},
		// The two readings can coincide.
		{"0x10", []string{"10"}},
		// Not a serial.
		{"", nil},
		{"hello", nil},
		{"0x", nil},
		{"zz:zz", nil},
		{"-5", nil},
		{"0", nil},
		{"1.5", nil},
	}
	for _, c := range cases {
		got := parseSerialLine(c.line)
		slices.Sort(got)
		want := slices.Clone(c.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("parseSerialLine(%q) = %v, want %v", c.line, got, want)
		}
	}
}

func TestDenyListFileFormats(t *testing.T) {
	p := writeDeny(t, `# revoked on 2026-12-01
0x2A   # trailing comment, hex
300                      # decimal-or-hex: both are denied (0x300 = 768)
not-a-serial
1f:2e

   # indented comment
`)
	d := NewDenyList(p)
	for _, c := range []struct {
		serial int64
		want   bool
	}{
		{0x2a, true}, {300, true}, {0x300, true}, {0x1f2e, true},
		{1, false}, {0x2b, false}, {301, false},
	} {
		if got := d.Denied(reqWithSerial(c.serial)); got != c.want {
			t.Errorf("serial %d (0x%x): denied = %v, want %v", c.serial, c.serial, got, c.want)
		}
	}
}

func TestDenyListNeverDeniesWithoutAVerifiedCertificateOrWhenDisabled(t *testing.T) {
	var nilList *DenyList
	if nilList.Denied(reqWithSerial(5)) {
		t.Fatal("a nil list denied")
	}
	for _, d := range []*DenyList{NewDenyList(""), NewDenyList("   ")} {
		if d.Denied(reqWithSerial(5)) {
			t.Fatal("a disabled list denied")
		}
	}
	d := NewDenyList(writeDeny(t, "5\n"))
	if d.Denied(httptest.NewRequest("GET", "/", nil)) { // no TLS at all
		t.Fatal("denied a request with no TLS state")
	}
	if d.Denied(nil) {
		t.Fatal("denied a nil request")
	}
	noSerial := httptest.NewRequest("GET", "/", nil)
	noSerial.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
	if d.Denied(noSerial) {
		t.Fatal("denied a certificate with no serial")
	}
}

func TestDenyListHotReload(t *testing.T) {
	p := writeDeny(t, "aa\n")
	d := NewDenyList(p)
	if !d.Denied(reqWithSerial(0xaa)) || d.Denied(reqWithSerial(0xbb)) {
		t.Fatal("initial list wrong")
	}
	// Rewrite with new content; push the mtime forward so the change is seen, and
	// clear the one-second stat throttle.
	if err := os.WriteFile(p, []byte("bb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Minute)
	if err := os.Chtimes(p, future, future); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.lastStat = time.Time{}
	d.mu.Unlock()
	if d.Denied(reqWithSerial(0xaa)) || !d.Denied(reqWithSerial(0xbb)) {
		t.Fatal("the rewritten list was not picked up")
	}
	// Same mtime and a different size is still a change (coarse-mtime filesystems).
	if err := os.WriteFile(p, []byte("bb\ncc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, future, future); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.lastStat = time.Time{}
	d.mu.Unlock()
	if !d.Denied(reqWithSerial(0xcc)) {
		t.Fatal("a rewrite with the same mtime but another size was missed")
	}
}

func TestDenyListThrottlesItsStat(t *testing.T) {
	p := writeDeny(t, "aa\n")
	d := NewDenyList(p)
	_ = d.Denied(reqWithSerial(1)) // stats now
	if err := os.WriteFile(p, []byte("bb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Minute)
	_ = os.Chtimes(p, future, future)
	if d.Denied(reqWithSerial(0xbb)) {
		t.Fatal("the file was re-read inside the one-second throttle")
	}
}

func TestDenyListMissingAndRemovedFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "later.txt")
	d := NewDenyList(p)
	if d.Denied(reqWithSerial(0xaa)) {
		t.Fatal("a missing file denied")
	}
	if err := os.WriteFile(p, []byte("aa\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.lastStat = time.Time{}
	d.mu.Unlock()
	if !d.Denied(reqWithSerial(0xaa)) {
		t.Fatal("a file created after start was not picked up")
	}
	// Removing the file keeps the last known list: a revocation is not undone by
	// the file going away (a deploy glitch, a remount).
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.lastStat = time.Time{}
	d.mu.Unlock()
	if !d.Denied(reqWithSerial(0xaa)) {
		t.Fatal("removing the file lifted the revocation")
	}
}

func TestDenyListKeepsTheLastListWhenAReadFails(t *testing.T) {
	d := NewDenyList(writeDeny(t, "aa\n"))
	// A single line longer than the scanner's limit makes the read fail.
	long := make([]byte, 2*1024*1024)
	for i := range long {
		long[i] = 'f'
	}
	if err := os.WriteFile(d.path, append(long, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Minute)
	_ = os.Chtimes(d.path, future, future)
	d.mu.Lock()
	d.lastStat = time.Time{}
	d.mu.Unlock()
	if !d.Denied(reqWithSerial(0xaa)) {
		t.Fatal("a failed read dropped the revocation list")
	}
}

func TestSerialHexAndKey(t *testing.T) {
	if got := SerialHex(&x509.Certificate{SerialNumber: big.NewInt(0xABC)}); got != "abc" {
		t.Fatalf("SerialHex = %q", got)
	}
	if SerialHex(nil) != "" || SerialHex(&x509.Certificate{}) != "" || serialKey(nil) != "" {
		t.Fatal("a missing certificate or serial must give an empty key")
	}
}
