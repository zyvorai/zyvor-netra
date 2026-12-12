// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package mtls

import (
	"bufio"
	"crypto/x509"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// DenyList is a hot-reloaded set of revoked certificate serial numbers, one per
// line, # comments allowed. Empty path disables.
//
// A line is read as hex (with or without 0x, upper or lower case, optionally
// colon-separated as openssl and browsers print it, or after "serial=") or as
// decimal. A line of digits only is both a valid hex and a valid decimal number,
// and nothing says which was meant, so both are denied: for a revocation list the
// wrong guess must not leave the intended certificate valid. Lines that are
// neither are ignored and logged with their line number.
type DenyList struct {
	path string

	mu       sync.Mutex
	serials  map[string]struct{}
	modTime  time.Time
	size     int64
	lastStat time.Time
}

// NewDenyList watches path (NETRA_AGENT_MTLS_DENY_SERIALS). Missing file is OK.
func NewDenyList(path string) *DenyList {
	path = strings.TrimSpace(path)
	if path == "" {
		return &DenyList{}
	}
	d := &DenyList{path: path}
	_ = d.reload()
	return d
}

// DenyListFromEnv builds from NETRA_AGENT_MTLS_DENY_SERIALS.
func DenyListFromEnv() *DenyList {
	return NewDenyList(os.Getenv("NETRA_AGENT_MTLS_DENY_SERIALS"))
}

// Denied reports whether the verified client certificate's serial is listed.
func (d *DenyList) Denied(r *http.Request) bool {
	if d == nil || d.path == "" {
		return false
	}
	cert := leaf(r)
	if cert == nil || cert.SerialNumber == nil {
		return false
	}
	d.refresh()
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.serials[serialKey(cert.SerialNumber)]
	return ok
}

func (d *DenyList) refresh() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if time.Since(d.lastStat) < time.Second {
		return
	}
	d.lastStat = time.Now()
	st, err := os.Stat(d.path)
	if err != nil {
		return
	}
	if !d.modTime.IsZero() && st.ModTime().Equal(d.modTime) && st.Size() == d.size {
		return
	}
	_ = d.reloadLocked()
}

func (d *DenyList) reload() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reloadLocked()
}

func (d *DenyList) reloadLocked() error {
	f, err := os.Open(d.path)
	if err != nil {
		if os.IsNotExist(err) {
			d.serials = map[string]struct{}{}
			d.modTime = time.Time{}
			d.size = 0
			return nil
		}
		slog.Warn("mtls deny list unreadable, keeping the last list", "path", d.path, "err", err)
		return err
	}
	defer f.Close()
	st, _ := f.Stat()
	out := map[string]struct{}{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		keys := parseSerialLine(line)
		if len(keys) == 0 {
			slog.Warn("mtls deny list: ignoring a line that is not a serial number", "path", d.path, "line", n)
			continue
		}
		for _, k := range keys {
			out[k] = struct{}{}
		}
	}
	if err := sc.Err(); err != nil {
		// A partial list would silently un-revoke everything after the bad spot.
		slog.Warn("mtls deny list read failed, keeping the last list", "path", d.path, "err", err)
		return err
	}
	d.serials = out
	if st != nil {
		d.modTime = st.ModTime()
		d.size = st.Size()
	}
	return nil
}

// parseSerialLine returns the normalised serial keys a line stands for: none for
// text that is not a serial, two for digits that are valid both as hex and as
// decimal, one otherwise.
func parseSerialLine(line string) []string {
	line = strings.ToLower(strings.TrimSpace(line))
	line = strings.TrimPrefix(line, "serial=")
	line = strings.TrimSpace(line)
	explicitHex := strings.HasPrefix(line, "0x")
	line = strings.TrimPrefix(line, "0x")
	if strings.ContainsRune(line, ':') {
		explicitHex = true // colon-separated bytes are only ever printed in hex
		line = strings.ReplaceAll(line, ":", "")
	}
	if line == "" {
		return nil
	}
	var keys []string
	if n, ok := new(big.Int).SetString(line, 16); ok && n.Sign() > 0 {
		keys = append(keys, serialKey(n))
	}
	if !explicitHex {
		if n, ok := new(big.Int).SetString(line, 10); ok && n.Sign() > 0 {
			if k := serialKey(n); len(keys) == 0 || keys[0] != k {
				keys = append(keys, k)
			}
		}
	}
	return keys
}

func serialKey(n *big.Int) string {
	if n == nil {
		return ""
	}
	return strings.ToLower(n.Text(16))
}

// SerialHex is the lowercase hex form of a certificate serial (for deny files).
func SerialHex(cert *x509.Certificate) string {
	if cert == nil || cert.SerialNumber == nil {
		return ""
	}
	return serialKey(cert.SerialNumber)
}
