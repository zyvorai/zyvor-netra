# Flow history streaming (OTLP logs, ClickHouse)

The controller keeps flow history for 7 days and 100 000 records
([`flow-log.md`](flow-log.md)). To keep it longer, stream each new delta to
a store of your own: an OpenTelemetry collector (OTLP/HTTP JSON logs),
ClickHouse (HTTP interface), or both. Off by default. Local history and its
APIs do not change.

This is not the same as `NETRA_OTLP_ENDPOINT` ([`otlp-push.md`](otlp-push.md),
which sends metrics, audit events and block events), the pull export in
[`flow-summary-export.md`](flow-summary-export.md), or the audit-only
[`snowflake-export.md`](snowflake-export.md).

## Delivery

- One record per delta, the same fields as `GET /api/v1/flows/history`.
- Each destination has its own queue (default 10 000 records). Agent reports
  never wait for it: when it is full, new records are dropped and counted.
- A batch (default 500) is sent when full, or after 5 s. Bodies are gzipped.
- A failed request is retried with exponential backoff (0.5 s to 30 s,
  jittered), 8 attempts in all, then the batch is dropped and counted. HTTP
  400, 413 and 422 are dropped at once. Redirects are not followed.
- The queue is in memory. A restart, crash or HA failover loses what it
  holds. At shutdown there is one flush of at most 3 s. History recorded
  before export was turned on is not backfilled.
- A retry after a lost answer can store a row twice.
- Leader-only in HA.

## Settings

| Env var | Default | Notes |
|---|---|---|
| `NETRA_FLOW_EXPORT_OTLP_ENDPOINT` | unset (off) | collector base URL; `/v1/logs` is appended |
| `NETRA_FLOW_EXPORT_OTLP_HEADERS` | | `k=v,k2=v2`, from a Secret |
| `NETRA_FLOW_EXPORT_CLICKHOUSE_URL` | unset (off) | HTTP interface, e.g. `https://ch:8443` |
| `NETRA_FLOW_EXPORT_CLICKHOUSE_DATABASE` | `default` | plain identifier |
| `NETRA_FLOW_EXPORT_CLICKHOUSE_TABLE` | `netra_flows` | must exist |
| `NETRA_FLOW_EXPORT_CLICKHOUSE_USER` / `_PASSWORD` | | from a Secret; sent as `X-ClickHouse-User` / `X-ClickHouse-Key` |
| `NETRA_FLOW_EXPORT_<OTLP\|CLICKHOUSE>_CA_FILE` | | PEM added to the system roots |
| `NETRA_FLOW_EXPORT_<OTLP\|CLICKHOUSE>_INSECURE_SKIP_VERIFY` | `false` | turns off certificate verification; logged |
| `NETRA_FLOW_EXPORT_QUEUE` | `10000` | records per destination |
| `NETRA_FLOW_EXPORT_BATCH` | `500` | at most 10 000 |
| `NETRA_FLOW_EXPORT_INTERVAL` | `5s` | longest wait for a batch to fill |
| `NETRA_FLOW_EXPORT_TIMEOUT` | `10s` | per request |

URLs may not contain credentials or a query string. Credentials are not
logged, and are redacted from destination error messages. Use `https`
whenever credentials leave the node; plain `http` with credentials logs a
warning. A bad setting stops `netrad` at startup.

## Helm

```bash
kubectl -n netra create secret generic netra-clickhouse \
  --from-literal=username=netra --from-file=password=./ch-password
helm upgrade netra helm/netra --reuse-values \
  --set flowExport.clickhouse.enabled=true \
  --set flowExport.clickhouse.url=https://clickhouse.data:8443 \
  --set flowExport.clickhouse.database=netra \
  --set flowExport.clickhouse.existingSecret=netra-clickhouse
```

OTLP: `flowExport.otlp.enabled`, `.endpoint`, `.existingSecret` (key
`headers`). For a private CA set `caSecret` to a Secret with `ca.crt`.

## ClickHouse schema

Create it before enabling export; Netra does not create or alter tables.
Adjust the database, TTL and ordering key to suit.

```sql
CREATE DATABASE IF NOT EXISTS netra;

CREATE TABLE IF NOT EXISTS netra.netra_flows
(
    observed_at     DateTime64(3, 'UTC'),
    node            LowCardinality(String),
    namespace       LowCardinality(String),
    pod             String,
    workload_kind   LowCardinality(String),
    workload_name   String,
    peer            String,
    port            UInt16,
    protocol        LowCardinality(String),
    direction       LowCardinality(String),
    app_protocol    LowCardinality(String),
    packets         UInt64,
    bytes           UInt64,
    blocked         UInt64,
    retransmissions UInt64,
    rtos            UInt64,
    srtt_us         UInt64,
    pid             UInt32,
    comm            String,
    dns_name        String,
    tls_sni         String
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(observed_at)
ORDER BY (namespace, workload_name, observed_at)
TTL toDateTime(observed_at) + INTERVAL 90 DAY;

CREATE USER IF NOT EXISTS netra IDENTIFIED BY '...';
GRANT INSERT ON netra.netra_flows TO netra;
```

Unknown columns are skipped, so a table made from an older schema keeps
accepting rows. `packets`, `bytes` and the other counters are deltas: sum
them.

## OTLP records

Scope `netra.flow`, resource `service.name=netra`. Severity is `WARN` when
`netra.blocked` is above zero, otherwise `INFO`. Attributes: `event.name`,
`k8s.node.name`, `k8s.namespace.name`, `k8s.pod.name`, `netra.workload.kind`,
`netra.workload.name`, `netra.peer`, `netra.port`, `network.transport`,
`netra.direction`, `netra.app_protocol`, `netra.packets`, `netra.bytes`,
`netra.blocked`, `netra.retransmissions`, `netra.rtos`, `netra.srtt_us`,
`process.pid`, `process.command`, `netra.dns_name`, `netra.tls_sni`. Empty
ones are left out. Records a collector reports in `partialSuccess` are counted
as failed and not resent.

The records name pods, peers, DNS names and processes: treat the destination
as sensitive data.

## Metrics

Present only while export is on. `sink` is `otlp` or `clickhouse`.

| Metric | Meaning |
|---|---|
| `netra_flow_export_records_total{sink,result}` | `sent`, `dropped_queue_full`, `dropped_send_failed`, `dropped_shutdown` |
| `netra_flow_export_send_errors_total{sink}` | failed requests, including retried ones |
| `netra_flow_export_queue_records{sink}` | records waiting |

## Tested

Unit tests use fake HTTP(S) servers. It has not been run against a real
ClickHouse server or OpenTelemetry collector, and the schema above has not
been executed. `helm template` was checked; no cluster deploy.
