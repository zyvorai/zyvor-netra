// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux

package agent

import (
	"bytes"
	"testing"

	"github.com/zyvorai/netra/internal/models"
)

// The key rebuilt from a decoded row must be the one the kernel wrote, or every
// endpoint reads as never established.
func TestConnectKey(t *testing.T) {
	v4 := connectKey(models.ConnectionAttemptStat{CgroupID: 7, Family: familyName(4), RemoteIP: "10.0.0.9", RemotePort: 443})
	want := make([]byte, 28)
	native.PutUint64(want, 7)
	copy(want[8:], []byte{4, 6, 0x01, 0xbb, 10, 0, 0, 9})
	if !bytes.Equal(v4[:], want) {
		t.Fatalf("v4 %v, want %v", v4, want)
	}
	v6 := connectKey(models.ConnectionAttemptStat{Family: familyName(6), RemoteIP: "::ffff:10.0.0.9", RemotePort: 80})
	if v6[8] != 6 || v6[9] != 6 || v6[22] != 0xff || v6[23] != 0xff || v6[27] != 9 {
		t.Fatalf("v6 %v", v6)
	}
}
