// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agent

import (
	"testing"

	"github.com/zyvorai/netra/internal/bpfabi"
)

// The agent decodes these map entries from raw byte offsets, so a struct that
// grows or shifts in C silently misreads in Go. The sizes below are what the
// decoders in this package index.
func TestRawDecodedStructSizesMatchC(t *testing.T) {
	c := bpfabi.StructSizes(t, "../../bpf/netra_tc.c", "../../bpf/netra_event.h")
	for name, want := range map[string]int{
		"obs_event": 196, "workload_flow_key": workloadFlowKeySize, "flow_key": globalFlowKeySize, "flow_value": flowValSize,
		"iface_flow_key": 44, "tcp_health_key": tcpHealthKeySize, "tcp_health_value": tcpHealthValSize,
		"tcp_pressure_value": 104, "udp_flow_key": udpHealthKeySize, "udp_flow_value": udpHealthValSize,
		"quic_observed_key": quicKeySize, "quic_observed_value": quicValSize,
		"connect_attempt_key": 28, "connect_attempt_value": 24, "connect_health_value": 32,
		"tcp_signal_value": 40, "dns_health_key": 104, "dns_health_value": 48,
		"tls_meta_key": 104, "tls_meta_value": 24, "http_meta_key": 112, "http_meta_value": 16,
		"http_status_key": 16, "http_status_value": 16, "icmp_error_key": 8, "icmp_error_value": 24,
		"policy_drop_key": 40, "policy_drop_value": 24, "kernel_drop_key": 8, "kernel_drop_value": 16,
		"ipv6_ext_key": 4, "ipv6_ext_value": 56, "shield_config": 32, "shield_stat_value": 24,
		"shield_src_key": 20, "shield_source_hit_value": 24, "syndrop_key4": 8, "syndrop_key6": 20,
		"lpm4_key": 9, "lpm6_key": 21, "port_key": 4, "dns_key": 96, "comm_key": 16,
	} {
		if got, ok := c[name]; !ok {
			t.Errorf("struct %s not found or not sizeable in bpf/netra_tc.c", name)
		} else if got != want {
			t.Errorf("struct %s is %d bytes in C, the agent decodes %d", name, got, want)
		}
	}
}
