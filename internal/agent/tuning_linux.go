// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux

package agent

import (
	"net"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/zyvorai/netra/internal/ctstats"
	"github.com/zyvorai/netra/internal/models"
	"github.com/zyvorai/netra/internal/tuning"
)

// ethtoolRing mirrors struct ethtool_ringparam.
type ethtoolRing struct {
	cmd                                                 uint32
	rxMax, rxMiniMax, rxJumboMax, txMax                 uint32
	rxPending, rxMiniPending, rxJumboPending, txPending uint32
}

const ethtoolGRingParam = 0x10

// readTuning collects the tuning advisor's snapshot. Everything is read-only.
func (a *Agent) readTuning() *models.TuningSnapshot {
	s := tuning.CollectCounters("/")
	s.Unknown = ctstats.Fill(s.Unknown, s.Counters, map[string]string{"insert_failed": "nf.insert_failed", "drop": "nf.drop", "early_drop": "nf.early_drop"})
	if now := time.Now(); now.Sub(a.tuningScanAt) >= 30*time.Second {
		a.tuningScan, a.tuningScanAt = tuning.ScanSockets("/", s.Sysctls["net.ipv4.ip_local_port_range"]), now
	}
	tuning.ApplyScan(&s, a.tuningScan)
	s.Rings = readRings()
	return &s
}

// readRings asks each NIC for its ring sizes. A driver that does not implement
// the query (veth, bridge, many virtual devices) is simply absent.
func readRings() []models.TuningRing {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	defer unix.Close(fd)
	var out []models.TuningRing
	for _, it := range ifs {
		if len(it.Name) >= unix.IFNAMSIZ {
			continue
		}
		ring := ethtoolRing{cmd: ethtoolGRingParam}
		// struct ifreq: the name, then ifr_data, padded to the union size.
		var req struct {
			name [unix.IFNAMSIZ]byte
			data unsafe.Pointer
			_    [16]byte
		}
		copy(req.name[:], it.Name)
		req.data = unsafe.Pointer(&ring)
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SIOCETHTOOL), uintptr(unsafe.Pointer(&req))); errno != 0 || ring.rxMax == 0 {
			continue
		}
		out = append(out, models.TuningRing{Interface: it.Name, RXCurrent: ring.rxPending, RXMax: ring.rxMax})
	}
	return out
}
