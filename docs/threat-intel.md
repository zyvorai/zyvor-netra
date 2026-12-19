# Threat-intel live pipeline

Operator-loaded IP/CIDR/DNS/SNI lists that match live agent metadata and
can optionally apply as lease-bounded denies. Metadata only — no payloads.

```text
PUT    /api/v1/intel/feed          # replace active feed (same body as preview; ?ttl=, X-Netra-Intel-Revision)
GET    /api/v1/intel/feed          # status + entries
DELETE /api/v1/intel/feed          # clear (appends an empty revision)
GET    /api/v1/intel/history       # last 16 revisions with entry snapshots
POST   /api/v1/intel/rollback/{revision}  # restore a retained revision; applies nothing
GET    /api/v1/intel/hits          # observe-only match against agents (?limit=, default 200, max 500)
POST   /api/v1/intel/apply         # leased deny import (confirm required)
POST   /api/v1/intel/preview       # parse only; still applies nothing
POST   /api/v1/watchlist/match     # same body; parse and observe-only match against agents (?limit=, default 200, max 500); never stores or applies
```

```bash
netractl intel feed FILE
netractl intel history
netractl intel rollback REVISION
netractl intel hits
netractl intel apply [--matched-only]
```

## Match results

`GET /api/v1/intel/hits` returns the feed status and a `match` object:
`hits`, `count`, `checked` (feed entries read) and `capped`. Each hit has
`type`, `value`, `kind` (`flow`, `event`, `dns` or `sni`), `node`, `namespace`,
`pod`, `subject`, `packets` and `blocked`. `capped` is true only when a match
was found and left out because of `limit`; a list that is exactly full is not
capped. An IPv4 address that an agent reports as `::ffff:a.b.c.d` matches the
feed's IPv4 entry. DNS and SNI entries match the name and its subdomains, not
look-alike names.

## Apply gates

`POST /api/v1/intel/apply` requires:

1. `mode=enforce` with an **active lease**
2. header `X-Netra-Confirm-Risk: high`
3. optional `?matchedOnly=true` to import only entries that currently hit

Fails open when the lease expires (same as every other deny).

**UX:** Threat boards → Threat intel feed / DNS intel hits. Parent catalog:
[`p0-p5-surfaces.md`](p0-p5-surfaces.md).

See also: [competitive-quantum.md](research/competitive-quantum.md), [firewall.md](firewall.md),
[buyers guide](sales/buyers-guide.md).

## Feed history, expiry and refresh

Feed imports now support canonical indicators, optional TTL and revision guards, retained history and rollback, optional persistent journaling and leader-owned HTTPS refresh. See [Security intelligence and review](security-review.md) for environment variables, API routes and failure/expiry behavior. Feed updates never apply deny entries.

A scheduled refresh whose source returns the same entries as the current revision extends that revision's expiry in place and does not publish a new revision, so a healthy source that rarely changes does not push your own revisions out of the 16 kept for rollback. A refresh that returns different entries publishes a new revision as usual.
