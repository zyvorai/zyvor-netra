# Network diagnostics

Findings about a node's network, each with the evidence, what to do in plain words,
the commands, their trade-off and how to verify and undo. It is **read-only**: Netra
changes nothing on the host, and needs no capability or mount it did not already have.

```bash
netractl netdiag                      # 5 minute window, every node
netractl netdiag 15m --node worker-1  # 30s to 1h
netractl netdiag --json
```

`GET /api/v1/netdiag?window=5m&node=worker-1`. Scoped principals are refused, as for
the other node-level reads. Console: **Network diagnostics**, beside the tuning advisor.
Upgrade the controller before the agents: an older
controller refuses a report that carries the new field.

## Checks

Counter checks use the change over the window. A lifetime total, a counter that went
backwards or a node with a single report (`warming`) produces nothing.

| Finding | Evidence | Raised when |
|---|---|---|
| link flapping | `/sys/class/net/*/carrier_changes` | 2 changes (critical 10) |
| physical layer errors | `rx_crc_errors`, `rx_frame_errors`, `tx_carrier_errors` | any (critical 10/s) |
| half duplex, under 1 Gb/s | `duplex`, `speed` of a link that is up | current value |
| bond member down or failing, LACP split | `/proc/net/bonding/*` | current value; failure count rising |
| tunnel MTU too large | tunnel MTU plus overhead exceeds the default route interface's MTU | current value |
| reassembly or fragmentation failures | `Ip.ReasmFails`, `Ip.FragFails` | any (critical 10/s) |
| TCP retransmits | `Tcp.RetransSegs` / `Tcp.OutSegs` | 2% of at least 1000 segments (critical 10%) |
| receiver not reading | `TcpExt.TCPToZeroWindowAdv` | 1/s |
| reverse-path filter drops | `TcpExt.IPReversePathFilter`, effective `rp_filter` | any (critical 10/s) |
| conntrack insert failed | `/proc/net/stat/nf_conntrack` | any (critical 10/s) |
| receive CPU imbalance | per-CPU `/proc/net/softnet_stat` | one CPU does 70% of at least 10000 packets/s, 4 or more CPUs |
| clock not synchronised | `adjtimex` (read mode) | current value |

The thresholds are heuristics chosen by us, not kernel limits.

## Cluster and DNS checks

| Finding | Evidence | Raised when |
|---|---|---|
| service without endpoints | services and pods the controller already lists (no new RBAC) | a ClusterIP service's selector matches no pod with a ready container |
| DNS search-suffix expansion | the agent's DNS response counters | 10 failed responses, per workload and node, for an outside name with a cluster suffix appended |

The service check is skipped with `?node=`. Headless services and services without a
selector are not checked; a pod counts as ready when any of its containers is, so a
partly ready pod hides a finding; `publishNotReadyAddresses` is not read; and a
workload deliberately scaled to zero is listed. At most 50 are shown.

The DNS check assumes the cluster domain `cluster.local`. Its counters are cumulative,
not windowed, and it sees only the lookups Netra captures (plain UDP). A name of a pod
behind a headless service in another namespace can match it too.

## Faults in plain words

```bash
netractl netdiag explain                      # 5 minute window, every node
netractl netdiag explain 15m --node worker-1  # 30s to 1h
netractl netdiag explain --json
```

`GET /api/v1/netdiag/explain?window=5m&node=worker-1`, or **Explain the faults** on
the Network diagnostics page. It adds no collector: it explains what these checks,
the [tuning advisor](tuning-advisor.md) and [drop attribution](drop-info.md) already
measure. It needs no model. Scoped principals are refused.

Each explanation has what is wrong, how we know (the measurement), the likely cause
with a confidence, a check, a command or setting to try, how to verify and how to
undo. Where the evidence does not identify a change, none is offered and the text
says so. Where there is no undo command, it says that too.

| Confidence | Meaning for the likely cause |
|---|---|
| `high` | the measurement itself identifies it |
| `medium` | the usual cause of this measurement; others are possible |
| `low` | only a symptom was measured |

| Timing | Meaning |
|---|---|
| `window` | a counter rose during the window |
| `current` | a value in the latest report |
| `since-start` | a running total (the DNS check): it may no longer be happening |

**Drop reasons** are explained only from their change between the first and last
report in the window. The sensor's totals run since it attached, so a large total
that did not move produces nothing, and nothing is said until a node has two
reports with drop counts. A reason needs at least 10 drops in the window (a
heuristic). Explained: netfilter, no socket, checksum, neighbour, packet too big,
no route, reverse path and packet-filter drops. Other reasons that rose are named
under `notChecked`. Example connections shown with a reason are from the running
total and are labelled so. TCP connect-failure counters are not used.

`notChecked` lists stale agents, warming windows, unreadable sources and sensors
that are off. An empty list of explanations is not a statement that the network is
healthy.

### Optional AI overview

Off by default, and a provider key set for [Ask Netra](ai.md) does not turn it on.
It needs both `NETRA_AI_API_KEY` and `NETRA_AI_EXPLAIN_FAULTS=true` on the
controller (Helm: `ai.enabled=true` and `ai.explainFaults=true`), and then a request
with `rewrite=true` (`netractl netdiag explain --rewrite`, or the button on the
page). It uses the same OpenAI-compatible provider and settings.

The model is sent, for at most 20 explanations: the check ID, severity, confidence,
timing, a sentence written by Netra, and counter names with how much they rose. It
is never sent node, interface, service, workload, process or DNS names, addresses,
ports, evidence text or commands, and there is no setting to add them. Its answer is
shown beside the explanations, marked unverified, and nothing is parsed from it or
run. If it fails, the explanations are unchanged.

## What is covered elsewhere

| Question | Where |
|---|---|
| Which sysctl or limit to change; ephemeral ports, neighbour and conntrack tables, ring and qdisc drops | [tuning advisor](tuning-advisor.md) |
| Link down, default route or gateway lost, failed neighbours, MTU changed | [netlink recorder](netlink-recorder.md) |
| MTU and unreachable errors sent by peers | [ICMP diagnostics](icmp-diagnostics.md) |
| DNS failures and latency | [DNS response diagnostics](dns-response-diagnostics.md) |
| What is dropping packets, including NetworkPolicy and netfilter | [drop explain](drop-explain.md), [NetworkPolicy coverage](netpol-coverage.md) |
| Sysctl baseline, including `rp_filter` per interface | [sysctl audit](sysctl-audit.md) |

## Limits

- Values are those of the network namespace the agent runs in: the node's with
  `hostNetwork` (the chart's default). Pods have their own counters, which are not read.
- Only device-backed, VXLAN, Geneve and WireGuard interfaces are read. veths,
  bridges and VLAN interfaces are not.
- The tunnel MTU check assumes an IPv4 underlay over the default route's interface
  and does not see per-route MTUs. Cilium and Open vSwitch tunnel devices are skipped
  because they limit packet size on the routes.
- Many virtual NICs report no speed or duplex; that is not a finding.
- The clock check says whether the kernel considers the clock synchronised, not how
  far it is from true time.
- Not checked: NIC offload settings, VLAN tagging on the switch, qdisc latency
  (bufferbloat), path MTU to a given destination.
- Anything unreadable is listed in `unknown`, never shown as zero.
- Conntrack counters come from `/proc/net/stat/nf_conntrack`, or over ctnetlink on
  kernels built without that file (Ubuntu 24.04 among them), which needs
  `CAP_NET_ADMIN` and may load the `nf_conntrack_netlink` module. Nothing is asked
  while conntrack itself is not loaded; the counters are then `unknown`.
- Tested with fixtures. It has not been run against a real host with these faults.

Counter and file meanings were checked against the kernel's
[`ip-sysctl.rst`](https://docs.kernel.org/networking/ip-sysctl.html),
[`snmp_counter.rst`](https://docs.kernel.org/networking/snmp_counter.html),
[`sysfs-class-net`](https://docs.kernel.org/admin-guide/abi-testing.html),
[`bonding.rst`](https://docs.kernel.org/networking/bonding.html), and
`net/core/net-procfs.c` and `include/uapi/linux/timex.h` in the kernel source.
