// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package collectors

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// lineConn must bound how much a hostile or broken peer can make the agent
// buffer: an endless line with no newline used to be read until the deadline.
func TestLineConnBoundsResponseSize(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var sent atomic.Int64
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64<<10)
		for i := range buf {
			buf[i] = 'a'
		}
		for sent.Load() < 256<<20 {
			n, err := c.Write(buf)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = lineConn(ctx, ln.Addr().String(), []string{"stats\r\n"}, func(string) bool { return false })
	if err == nil {
		t.Fatal("expected an error for an oversized reply")
	}
	if got := sent.Load(); got > 64<<20 {
		t.Fatalf("peer wrote %d MiB before the collector gave up; reply must be capped", got>>20)
	}
}
