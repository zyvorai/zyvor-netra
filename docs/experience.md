# Workload digital experience

Per-workload scorecard from existing Netra signals — no endpoint agent.
Parent: [`p0-p5-surfaces.md`](p0-p5-surfaces.md).

## How it works

For each attributed workload, the controller blends:

| Signal | Source |
|---|---|
| Connect-establishment latency | Path / sockops connect timing |
| TCP retransmissions / RTOs | TCP health counters |
| DNS failure ratio | DNS query vs failure metadata |

Each row also carries the timings behind the score so a slow connect and a
slow lookup can be told apart: `avgConnectUs` / `maxConnectUs` (TCP connection
establishment) and `avgDnsUs` / `maxDnsUs` (time to an answer, averaged over the
answered lookups only, so unanswered queries do not dilute it). A value of zero
or a missing field means no samples. The DNS timings are for display and do not
change the score. They are typical values per connection and per lookup, not a
per-request sum: lookups are cached and shared between connections.

Score is **0–100** (higher = healthier). Rows are sorted worst-first so
platform owners can chase “apps feel slow” without installing a DEM agent.

Optional SLO-style breach flags appear when latency / failure ratios cross
internal thresholds (see API `note` / row fields).

```text
GET /api/v1/insights/experience
netractl insights experience
```

**UX:** Threat boards → Fit → Experience. Each row shows the score, the connect and DNS timings, retransmissions and DNS failures. Complements Path, Drop, and Congestion Map.

Rate, errors, and duration over a window are a separate board, not this score. `GET /api/v1/insights/red` uses flow-counter deltas, blocked packets, TCP retransmission/RTO, and average SRTT. `http5xx` is a cumulative cleartext HTTP/1 count, not a request latency and not HTTP/2 or HTTP/3. See [`flow-log.md`](flow-log.md).

## Boundaries

- Metadata and kernel counters only — not synthetic user journeys  
- Not a replacement for APM traces  

See [competitive-sse.md](research/competitive-sse.md), [buyers guide](sales/buyers-guide.md).
