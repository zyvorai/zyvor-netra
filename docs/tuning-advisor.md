# Tuning advisor

Netra could show where packets are lost. The tuning advisor adds which setting the
evidence says to change, by how much, and how to undo it. It is **read-only**: Netra
never writes a sysctl, a limit or a ring size. The commands are text for you to run.

<picture><source media="(prefers-color-scheme: dark)" srcset="ux/console/tuning-dark.webp"><img src="ux/console/tuning-light.webp" alt="The Tuning advisor page: the packet path from NIC to application with loss per stage, used-versus-limit meters, and ranked suggestions."></picture>

<sub>Screenshots use fixture data, not a real cluster.</sub>

```bash
netractl tuning                      # 5 minute window, every node
netractl tuning 15m --node worker-1  # 30s to 1h
netractl tuning --json
```

`GET /api/v1/tuning?window=5m&node=worker-1`. Console: **Network > Tuning advisor**.
Scoped principals are refused, as for the other node-level reads.

## What a suggestion contains

The evidence, the current value, the suggested value and direction, why, the
trade-off, the scope, and four commands: apply now, keep after reboot (its own
`/etc/sysctl.d/90-netra-<id>.conf`, or a limit drop-in), verify, and undo. On Alpine
and other OpenRC systems, `/etc/sysctl.d` is applied at boot by the `sysctl` service
(`rc-update add sysctl boot`). A later file that sets the same key overrides it.

<img src="ux/console/tuning-commands.webp" alt="One suggestion with its apply, persist, verify and undo commands.">

## Rules

Counter evidence is the **change over the window**. Lifetime totals never produce a
suggestion, a counter that went backwards is ignored, and until a node has sent two
reports it is `warming` and only current-level (gauge) rules apply.

| Evidence | Suggestion |
|---|---|
| `softnet_stat` dropped rising | raise `net.core.netdev_max_backlog` |
| `softnet_stat` time_squeeze at 10/s or more | raise `netdev_budget` and `netdev_budget_usecs` |
| NIC `rx_missed_errors` / `rx_fifo_errors` rising | raise the RX ring with `ethtool -G` (only up to the hardware maximum) |
| `Udp.RcvbufErrors` / `SndbufErrors` rising | raise `net.core.rmem_max` / `wmem_max` (not `wmem_max` while the neighbour table is full, which fails sends the same way) |
| `Udp.MemErrors`; TCP memory pressure | raise `udp_mem` / `tcp_mem`, only if the new maximum stays within a quarter of RAM |
| TCP pruned data or backlog drops (no memory pressure); `PruneCalled` and `TCPRcvCollapsed` alone lose nothing | raise the maximum of `tcp_rmem` |
| `TCPTimeWaitOverflow` rising | raise `tcp_max_tw_buckets` |
| `ListenOverflows` rising | raise `somaxconn`, or, if the [listen-queue sampler](listen-queues.md) saw a full listener with a smaller backlog, the application's `listen()` backlog |
| `TCPReqQFullDrop` / `ReqQFullDoCookies` rising (cookies only: warning), or `tcp_syncookies` off and `ListenDrops` beyond `ListenOverflows` | raise `tcp_max_syn_backlog`; turn `tcp_syncookies` on if it is off |
| conntrack 80% full | raise `nf_conntrack_max`; **lower** `nf_conntrack_tcp_timeout_established` if it is above one day |
| neighbour `table_fulls` rising, or 90% of `gc_thresh3` | raise the three `gc_thresh` values |
| `file-nr` 80% of `file-max` | raise `fs.file-max` |
| a process at 80% of its open-file limit | raise `LimitNOFILE` (not a sysctl) |
| 70% of the port range in use toward one destination | widen `ip_local_port_range` |

Loss that no setting fixes is listed separately as **not tunable**: Netra policy
drops, netfilter (firewall or NetworkPolicy) drops, BPF and socket filters, missing
routes, reverse-path filtering, checksum and MTU errors, closed ports and qdisc
drops. Firewall and drop-reason entries need [drop attribution](drop-info.md).

Severity is `critical` at 10 lost events a second, or a table 90% full; otherwise
`warning`. These thresholds and the suggested values (usually double, with a ceiling)
are conservative starting points chosen by us. They are not measurements of your
workload: change one thing and watch its counter.

## Scope: host-wide, per network namespace, unknown

Each evidence line says `host-wide` or `network namespace`. The namespace is the one
the agent runs in: the node's own with `hostNetwork` (the chart's default). Pods have
their own `somaxconn`, `tcp_*` values and counters, which are not read; a node-level
change does not alter them.

- The open-file scan and the namespace check need the **host PID namespace**.
  Without it the process gauge is `unknown`, no limit is suggested and the
  namespace is reported as `unknown`.
- Anything unreadable is listed in `unknown` and shown as unknown, never zero.
- Conntrack counters are read over ctnetlink on kernels built without
  `/proc/net/stat/nf_conntrack` (see [network diagnostics](network-diagnostics.md#limits)).
- Ports held by SNAT in conntrack are not counted (see [capacity forecast](capacity-forecast.md)).
- Ring sizes come from `ETHTOOL_GRINGPARAM`; virtual devices often have none.

## Enabling the open-file and namespace checks

Off by default. The chart sets `hostPID` on the agent DaemonSet with this value
(and also with `agent.procMetaEnabled`, TLS uprobes or app discovery):

```bash
helm upgrade netra ./helm/netra --reuse-values --set agent.hostPID=true
```

**Security cost.** The agent is already a privileged pod. With `hostPID` it also
sees every process on the node, so a compromised agent can directly read any
process's `/proc` entry (environment variables and open files included), signal
it, or enter its namespaces. Netra's scan reads only `comm`, the open-file limit
and the number of descriptors. Undo with `--set agent.hostPID=false`.

## Cost and storage

The agent reads a fixed list of `/proc` and `/sys` files each report, and walks the
TCP socket table and `/proc/<pid>/fd` at most every 30 seconds (up to 8192
processes). The controller keeps up to an hour of counters per node in memory; a
restart starts again. Upgrade the controller before the agents.

## What has been load-tested

The collector and rules (`internal/tuning`, not the agent, controller or console)
were run in a QEMU VM: Linux 7.3 (Alpine `linux-virt`), arm64, 4 vCPUs, traffic
over loopback, dummy and veth devices, two samples per scenario.

- Rose under the load it names: listen overflow, SYN queue (cookies on and off),
  UDP receive buffer errors, softnet drops (with RPS on loopback; lowering
  `netdev_max_backlog` alone produced none), `time_squeeze`, TIME_WAIT overflow,
  neighbour table full. The conntrack and ephemeral-port gauges were checked at or
  near their limits.
- Changed as a result: healthy bulk TCP raised `PruneCalled` about 10/s and
  `time_squeeze` up to 7/s with no loss, a full neighbour table raised
  `Udp.SndbufErrors`, and SYN drops with cookies off raised only `ListenDrops`.

**Still unverified:** `SndbufErrors` from a genuinely full send buffer, TCP
pruned and backlog drops, TCP memory pressure, the open-file gauges,
`nf.drop`/`nf.early_drop` (that kernel has no `/proc/net/stat/nf_conntrack`), NIC
ring misses and the ethtool ring read, real NICs, x86_64, the cost of the scan on a
busy node, and whether the suggested values help a real workload. The thresholds
come from one small VM, not a fleet.

Meanings of the sysctls were checked against the kernel's
[`net.rst`](https://docs.kernel.org/admin-guide/sysctl/net.html),
[`ip-sysctl.rst`](https://docs.kernel.org/networking/ip-sysctl.html) and
[`nf_conntrack-sysctl.rst`](https://docs.kernel.org/networking/nf_conntrack-sysctl.html).
