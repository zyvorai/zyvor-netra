// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux

package ctstats

import (
	"errors"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// ipctnlMsgCtGetStatsCPU is IPCTNL_MSG_CT_GET_STATS_CPU.
const ipctnlMsgCtGetStatsCPU = 4

// read sums the per-CPU counters of the agent's network namespace. It needs
// CAP_NET_ADMIN.
func read() (map[string]uint64, error) {
	req := nl.NewNetlinkRequest(unix.NFNL_SUBSYS_CTNETLINK<<8|ipctnlMsgCtGetStatsCPU, unix.NLM_F_DUMP)
	req.AddData(&nl.Nfgenmsg{NfgenFamily: unix.AF_UNSPEC, Version: nl.NFNETLINK_V0})
	msgs, err := req.Execute(unix.NETLINK_NETFILTER, 0)
	if err != nil {
		return nil, err
	}
	sums := map[string]uint64{}
	for _, m := range msgs {
		if err := parse(m, sums); err != nil {
			return nil, err
		}
	}
	if len(sums) == 0 {
		return nil, errors.New("no conntrack statistics")
	}
	return sums, nil
}
