// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package afcapture

import "time"

const (
	readBackoffMin = 10 * time.Millisecond
	readBackoffMax = time.Second
)

// readBackoff paces retries of a failing socket read so a persistent error
// (interface down, ENOBUFS storm) cannot spin a core at 100%. The delay
// doubles per consecutive failure up to readBackoffMax and resets on the
// next successful read.
type readBackoff struct{ cur time.Duration }

// next returns how long to wait before retrying and grows the delay.
func (b *readBackoff) next() time.Duration {
	if b.cur == 0 {
		b.cur = readBackoffMin
	} else if b.cur *= 2; b.cur > readBackoffMax {
		b.cur = readBackoffMax
	}
	return b.cur
}

func (b *readBackoff) reset() { b.cur = 0 }
