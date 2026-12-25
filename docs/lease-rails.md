# Lease safety rails

Operator-configured limits checked when a deny lease is created (a denyset `add` or `extend`). **Every rail is off unless you set it**, so a controller with no `NETRA_LEASE_*` variables behaves exactly as before.

| Variable | Rail | Code |
|---|---|---|
| `NETRA_LEASE_MAX_CONCURRENT` | most denyset leases active at once (all owners, after the apply) | `lease_rail_max_concurrent` |
| `NETRA_LEASE_MAX_DURATION` | longest lease, e.g. `2h`. Also bounds the enforce-mode lease of `PUT /api/v1/ebpf/mode`, the NetPol default-deny lease and the node-isolation enforce lease | `lease_rail_max_duration` |
| `NETRA_LEASE_MAX_BREADTH_V4` | total IPv4 addresses across active CIDR leases (a `/24` is 256) | `lease_rail_max_breadth` |
| `NETRA_LEASE_MAX_BREADTH_V6` | total IPv6 `/64` networks across active CIDR leases (a `/48` is 65536) | `lease_rail_max_breadth` |
| `NETRA_LEASE_BREAK_GLASS_REQUIRED=true` | a catch-all (`/0`) rule, or a rule the lockout check says reaches a protected destination, needs a break-glass confirm | `lease_rail_catch_all`, `lease_rail_protected` |
| `NETRA_LEASE_ACTOR_RATE=10/1m` | lease creations plus extensions per caller per window (the caller is the verified identity, else the credential kind, never the self-asserted `X-Netra-Actor` label) | `lease_rail_actor_rate` |

A malformed value is reported on `GET /api/v1/ebpf/deny-leases/rails` (`configError`) and in the controller log, and the rails stay off rather than guess.

## Starting enforcement (`PUT /api/v1/ebpf/mode`)

Rails that only ran on a denyset apply could be sidestepped by staging a rule directly (`POST /api/v1/ebpf/cidr`, `/deny`, `/port` and the other rule routes) and then switching to enforce. So when enforcement starts, the controller also checks **every deny rule that is staged at that moment**, however it was added:

| Rail | At enforce start |
|---|---|
| `NETRA_LEASE_MAX_BREADTH_V4` / `_V6` | addresses and `/64`s across all staged IP and CIDR deny rules. Not waivable |
| `NETRA_LEASE_BREAK_GLASS_REQUIRED=true` | a staged catch-all (`/0`), or a staged rule that reaches a protected destination (see [Which rules are judged](#which-rules-are-judged)), needs `breakGlass` |
| `NETRA_LEASE_MAX_DURATION` | the enforce lease itself (as before) |

Rules held by a denyset lease are not checked again: they passed the rails when they were applied, with whatever break-glass that apply carried. The gate covers the rules that never did. Lease count and actor rate are about creating leases, so they are not checked here. Going back to `observe` is never gated. With no `NETRA_LEASE_*` variable set nothing changes.

A refusal is HTTP 422 with the same stable `code` and `trips` as a denyset apply, the mode does not change, and the attempt is on the lease timeline under the owner `enforce-mode`, in the audit log (`ebpf.denyset.rail.reject`) and in `netra_lease_rail_trips_total{code}`. To proceed past a waivable rail:

```sh
netractl ebpf mode enforce 15m --break-glass "INC-4411 isolating the compromised subnet"
```

In the console, the same refusal appears under **Enforce lease** on the eBPF page with a justification field and an **Enforce anyway** button. The button stays disabled until the text is 8 to 200 characters. A breadth refusal shows only the message, because it cannot be waived.

The justification (8 to 200 printable characters) is audited as `ebpf.enforce.breakglass` and shown on the timeline. The MCP tool `netra_ebpf_mode` takes the same `breakGlass` field.

## Adding rules while enforcement is running

A rule added after enforcement has started takes effect at once, so the controller checks it before staging it: the catch-all, protected-destination and breadth rails apply to the rules being added by `/deny`, `/deny/import`, `/cidr`, `/port`, `/dns`, `/sni`, `/process`, `/uid`, `/capability`, `/rate`, rule edit and rollback, intel apply and auto-mitigate. A refused rule is not staged, and the answer is HTTP 422 with the same `code` and `trips` as above.

To add a rule past a waivable rail, send the justification (8 to 200 printable characters) in the `X-Netra-Break-Glass` header. It is audited as `ebpf.enforce.breakglass`. Auto-mitigate never sends it.

- **Console.** A refused add, edit or rollback on the eBPF page shows **Rule not added** with a justification field and an **Add anyway** button, which resends the same request with the header. A browser can only put ASCII in a header, so this field takes 8 to 200 plain ASCII characters.
- **`netractl`.** Add `--break-glass` to `ebpf deny add|import`, `cidr|port|uid|dns|sni|process|capability add`, `rate set`, `rules patch|rollback`, `netpol rule add`, `netpol v2 enable`, `netpol quarantine` or `intel apply`:

  ```sh
  netractl ebpf cidr add 0.0.0.0/0 egress --break-glass "INC-4411 isolating the node pool"
  ```

- **MCP.** The matching rule tools take `breakGlass`; `netra_intel_apply` and `netra_ebpf_ai_destinations_deny` take `break_glass`.

With no rail configured nothing changes. In observe mode rules are staged unchecked and are judged when enforcement starts.

## Which rules are judged

| Rule | Counts as reaching a protected destination when |
|---|---|
| address, CIDR, port | the lockout check says so. Only these have a catch-all and count toward breadth |
| DNS and SNI deny | the name matches a name in `NETRA_PROTECTED_DESTINATIONS` |
| process deny | the name matches a `process:` entry there |
| UID deny | the UID is 0: root daemons include the kubelet and resolvers. Other UIDs are not judged |
| capability deny | always: root processes hold every capability |
| destination rate limit | the destination is protected, at any limit |
| NetPol v2 deny rule | the peer, or the port of a port-only rule, is protected |

NetPol v2 ignores the fast-path mode, so its deny rules are judged whenever they come into force: when a rule is added with the engine on, and when the engine is switched on with rules staged (`PUT /api/v1/ebpf/netpol/v2/config`), in observe mode too. They are not judged again at enforce start.

Not judged:

- **SYN-drop and SYN-drop CIDR entries.** They are not denies. Each one only narrows an existing exact or CIDR deny to new TCP connections, so `0.0.0.0/0` on its own drops nothing, and the deny it narrows is judged as a full deny.
- **Executable-hash deny.** The controller cannot tell which binary a hash names.
- **Connection-rate caps.** Per workload, at least one new connection per second.
- **XDP shield.** A per-source packet ceiling with its own mode, not a deny rule.
- **NetPol default-deny.** It has its own plan receipt, risk confirmation and lease; only `NETRA_LEASE_MAX_DURATION` is added.
- **Node isolation.** An admin-only allow list with shadow mode and its own lease, which always keeps the controller reachable; only `NETRA_LEASE_MAX_DURATION` is added.
- **NetPol v1.** No API adds deny rules to it.

## Break-glass

With the break-glass rail on, a request that would add a catch-all or protected-destination rule passes only with `breakGlass` (a justification of 8 to 200 printable characters). It is recorded on the lease timeline and as the audit event `ebpf.denyset.breakglass` with the actor, rail codes and reason. Break-glass waives only those two rails. Count, duration, breadth and rate always hold. An invalid justification is refused with `lease_rail_break_glass_invalid`.

## Dry run

`netractl denyset plan FILE` (and `POST /api/v1/ebpf/denysets/plan`, MCP `netra_denyset_plan`) reports `rails.trips` (what would refuse the apply), `breakGlassRequired` and `applicable`. A dry run never consumes the rate budget. A plan blocked by a hard rail gets no apply receipt. At most 1000 receipts are outstanding at once; a new one past that drops the one closest to expiry.

## Decisions are visible

Every refusal returns a stable `code` (HTTP 422, or 429 for the rate rail) and `trips`, is written to the lease timeline as a `reject` event, audited as `ebpf.denyset.rail.reject`, and counted in `netra_lease_rail_trips_total{code}`. A rate-limited apply counts toward the actor's budget even when another rail refuses it.

`GET /api/v1/ebpf/deny-leases/rails`, `netractl denyset rails`, MCP `netra_deny_lease_rails` and the **Deny Leases** console page show the configuration and current usage. Rails cannot be changed through the API; they are environment configuration.
