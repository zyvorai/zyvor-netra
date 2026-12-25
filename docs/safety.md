# Safe by design

What Netra promises about enforcement and collection.

[Back to the README](../README.md)

---

## Safe by design

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ux/readme-lease-safety.jpg">
  <img alt="Lease-bounded enforcement: observe, leased enforce, automatic return to observe" src="ux/readme-lease-safety-light.jpg">
</picture>

| Promise | What it means |
|---|---|
| Observe-first | Rules can be staged while observing. Nothing is dropped until you enforce |
| Leased enforcement | Returns to **observe** when the lease expires, the agent cannot refresh controller state, the controller restarts, or HA leadership changes |
| Limited collection | Flow and process metadata carries no argv/cmdline and no Secret contents. Opt-in sampled sensors keep counts only. **Packet capture does record packet bytes**, and auto-capture on critical drops is on by default: set `alerting.autoCapture.enabled=false` to turn it off ([Capture](capture.md)) |
| Gated automation | MCP mutations stay behind `NETRA_MCP_ALLOW_MUTATIONS`; AI endpoints are read-only |
| Cilium-safe | Never modifies or pins over Cilium-owned BPF maps |

Details: [Architecture and visibility boundaries](architecture.md) · [Safety and persistence](install.md#safety-and-persistence).

> Releases up to 0.34.0 did not return NetPol rules, the XDP shield or connection-rate caps to observe on a node cut off from the controller; only the global mode did. See [CHANGELOG.md](../CHANGELOG.md) for the release that carries the fix.
