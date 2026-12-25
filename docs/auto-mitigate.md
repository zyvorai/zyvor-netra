# Volumetric auto-mitigation

GA emergency controls when SYN-flood findings or UDP amplify packet
deltas appear. On by default (`automitigate.enabled` /
`NETRA_AUTOMITIGATE_ENABLED=true`); set `enabled: false` to disable.
**Requires an active enforce lease**; does nothing in observe mode.
Fails open when the lease ends (expiry, a switch to observe, or a controller restart): the deny rules and connection-rate caps it added (and SYN-drop flags added by earlier versions) are removed (audit entry `ebpf.automitigate.revert`), and a shield change it made is restored to what you had before (`ebpf.shield.auto-revert`). A shield change you make yourself is never reverted. Extending a lease before it ends keeps them. A node that cannot reach the controller ends the connection-rate caps and the shield change itself when the lease expires.

To keep a deny it added, add it again yourself while the lease runs; it is then your rule. On the first start after upgrading, rules already recorded as added by `automitigate` are removed too, except SYN-drop flags, which recorded no author: check `GET /api/v1/ebpf/config`.

```bash
# Chart default is enabled; override if needed:
export NETRA_AUTOMITIGATE_ENABLED=true
# optional thresholds:
export NETRA_AUTOMITIGATE_INTERVAL=30s
export NETRA_AUTOMITIGATE_CONN_RATE=10
export NETRA_AUTOMITIGATE_UDP_DELTA=100000
export NETRA_AUTOMITIGATE_SHIELD_SYN_PPS=10000
export NETRA_AUTOMITIGATE_SHIELD_UDP_PPS=20000
```

```text
GET /api/v1/ebpf/auto-mitigate
GET /api/v1/ebpf/auto-mitigate/preview
netractl ebpf auto-mitigate
```

`GET …/preview` is a **shadow** evaluation: same scan/UDP rules as a live
tick, but it never mutates store or datapath. Candidates include a
`skipped` reason when there is no enforce lease or a 10-minute cooldown
already applied. Metric anomalies never feed this path. MCP:
`netra_ebpf_auto_mitigate_preview`.

## What it does

| Signal | Action |
|---|---|
| `scandetect` `syn_flood` finding | Conn-rate limit on the workload; optional XDP Shield SYN PPS tighten |
| UDP dest packet delta ≥ threshold across a poll interval | Exact-IP deny + optional Shield UDP PPS tighten |

Needs scan detect (GA default, `NETRA_SCANDETECT_ENABLED`) for the SYN-flood path.

Auto-mitigate never adds [SYN-drop flags](syn-drop.md). A flag drops nothing by
itself: it narrows an existing exact-IP deny to new TCP connections, so adding one
for a flooded destination would weaken your own deny on that address.

### How the UDP delta is measured

The agent reports cumulative per-destination counters. The engine reads them on
every tick, whether or not a lease is active, and acts on the packets added since
the previous reading:

- The first reading of a destination only seeds its baseline, so starting an
  enforce lease on a busy node does not block a destination for its lifetime
  total. The first tick that can act is one interval later.
- Rows of one destination on one node (one per source port and hook) are summed
  before the delta is taken.
- A counter that goes down (an agent restart, or a row that disappeared) counts as
  no delta for that interval, so a doubtful reading means no action.
- When more destinations qualify than `MaxActionsPerTick`, the largest deltas go
  first.
- Cooldown entries and baselines for destinations no longer reported are dropped.

**UX:** Threat boards → Auto-mitigate. Parent catalog:
[`p0-p5-surfaces.md`](p0-p5-surfaces.md).

See also: [scan-detect.md](scan-detect.md), [tcx-and-shield.md](tcx-and-shield.md),
[competitive-quantum.md](research/competitive-quantum.md), [buyers guide](sales/buyers-guide.md).
