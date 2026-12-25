# Maturity

What is generally available, and what is on by default.

[Back to the README](../README.md)

---

## Maturity

Shipped observe and leased-control surfaces are **GA**. The table below says what runs by default versus what stays opt-in for privacy or safety ([architecture](architecture.md), [CHANGELOG.md](../CHANGELOG.md)):

| Area | Status |
|---|---|
| cgroup skb ingress/egress, connect/sendmsg, sockops hooks | GA (default) |
| `kfree_skb` drop reasons, TCX, XDP | GA (optional attach), on selected interfaces |
| Enforcement | GA — observe by default; leased enforce returns to observe |
| TLS SNI, HTTP Host, DNS names and query types | GA (default, `NETRA_L7=auto`), Linux 5.17+; dropped on older kernels |
| TLS fingerprints (JA3/JA4) | GA (default, `agent.tlsfp: auto`) |
| DNS anomaly detect / scan detect | GA (default); observe-only |
| Per-second metrics, anomalies, metric alerts | GA (default, `NETRA_METRICS_ENABLED`); alerts only notify |
| Auto-capture on critical drops | GA (default); bounded duration/cooldown/PPS; disable with `alerting.autoCapture.enabled=false` |
| Auto-mitigate (volumetric) | GA (default); acts only under an active enforce lease; fails open |
| Node isolation | GA — loaded (`agent.nodeIsolation: auto`), inert until a per-node policy is set; shadow or enforce (leased) |
| Security review, threat-feed history and rollback | GA (read-only); HTTPS feed refresh only when `NETRA_INTEL_SOURCE_URL` is set |
| Flow-history reports (drift, volume shift, periodic egress) and NetworkPolicy coverage | GA (read-only); coverage needs `get`/`list` on NetworkPolicies |
| Historical deny preview (flow history) | GA — live counters plus optional `--since` / flowlog window |
| Sampled L7 and TLS plaintext sensors | Opt-in (privacy), off by default |
| Cilium `CiliumNetworkPolicy` and Hubble integration | Opt-in (`cilium.enabled`, `hubble.enabled`) |
| MCP mutating tools | Opt-in (safety, `NETRA_MCP_ALLOW_MUTATIONS`) |
