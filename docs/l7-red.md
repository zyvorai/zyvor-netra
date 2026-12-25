# Per-service RED from sampled L7 traffic

Request rate, errors and latency per workload and service port, built from the
samples of [`l7-sampling.md`](l7-sampling.md). It needs `NETRA_L7_SAMPLE=auto|required`
on the agent; nothing new is attached and no payload is stored or sent.

This is not [`GET /api/v1/insights/red`](flow-log.md), which is per pod and built
from flow counters (packets, drops, retransmits, TCP round-trip time).

```
GET /api/v1/l7/red?role=served&namespace=shop&protocol=http1&node=worker-1&limit=200
netractl ebpf l7-red [served|issued|all]
MCP netra_l7_red
```

The console shows it on the L7 page, under **Service RED**.

| Field | Meaning |
|---|---|
| `workload` | `Kind/Name` (ReplicaSets count as their Deployment), `Pod/name`, or empty for host and unresolved traffic |
| `role` | `served`: the workload is the server. `issued`: it is the client. Never add the two |
| `sampledRequests`, `sampledResponses`, `sampledErrors`, `sampledServerErrors` | samples in the window, not totals |
| `sampledRatePerSec` | requests per second actually seen: a floor (a retransmitted segment can be seen twice) |
| `estimatedRatePerSec` | sampled rate times the node's `eligible/emitted` factor |
| `errorRatio` | errors over sampled responses |
| `p50Ms`, `p95Ms`, `p99Ms`, `latencySamples` | time to the first response segment, as histogram bucket upper bounds (0.5 ms to 10 s) |
| `partial` | `sampled`, `no_paired_latency`, `responses_not_classified` |

The window slides over at most five minutes, held by each agent in 10 second
buckets. An agent restart empties it.

## Where the numbers are partial

- **Sampling.** At most one segment per connection and direction per
  `NETRA_L7_SAMPLE_GAP` (100 ms). The scale factor is one number for the whole
  node, so a quiet service is over-estimated and a busy one under-estimated.
  Rare errors can be missed, and the error ratio is only that of the sample.
- **TLS.** Encrypted traffic is invisible here. A service that is missing, or
  shows few requests, is not necessarily idle. The OpenSSL sampler
  ([`tls-plaintext.md`](tls-plaintext.md)) reports node totals only and is not
  broken down per service.
- **Latency** is recorded only for unambiguous pairs: a request is paired only
  when no response of that connection was sampled in the last gap (so the reply
  cannot have been rate-limited away), and two requests before a reply discard
  both. HTTP/2 pairs by stream id. On a pipelined connection a predecessor that
  was not sampled can still cause a mispair. A busy connection yields few pairs.
  It is time to first byte as seen at the node, not time to the whole response.
- **Protocols.** Only configured ports. Kafka responses are not classified, so
  no errors or latency. gRPC errors and latency depend on the trailers falling
  inside a sampled segment, so both are often missing. HTTP errors are status
  400 and above; `sampledServerErrors` counts 5xx and non-OK gRPC.
- **Bounds.** 256 keys per 10 s bucket and 200 services per node report; what
  did not fit is counted in `dropped`.

## Trace context

Netra does not read or propagate W3C `traceparent`. Only the first 128 bytes of
a segment are sampled, and the header usually sits after the request line,
`Host` and other headers, so reading it would give sporadic IDs. Propagating it
would mean changing traffic, which an observe-only program does not do.

## Prometheus

Written only with `NETRA_METRICS_WORKLOAD_LABELS=on`, for at most
`NETRA_METRICS_WORKLOAD_MAX` services (busiest first). Labels: `namespace`,
`workload`, `protocol`, `port`, `role`. No hosts, paths or operations.

`netra_service_red_sampled_request_rate`, `_estimated_request_rate`,
`_error_ratio`, `_latency_p50_seconds`, `_latency_p95_seconds`,
`_latency_p99_seconds`, and `netra_service_red_services_omitted`. These are
gauges over the sliding window: do not apply `rate()`.

A scoped credential sees only the services of its namespaces.
