# Signing in to the dashboard

The web dashboard is gated behind a login screen. **Testers: there is no
built-in password.** `admin` / `Admin@321` will not work.

![Sign in](https://zyvorai.github.io/zyvor-netra/console/login-light.webp)

## How to sign in (copy this)

1. Open `https://<controller-host>:30870/` (port/TLS: [HTTPS default](architecture.md#https-default)). Accept the browser's self-signed cert warning if needed; with the Helm chart the certificate is kept in the `netra-tls` Secret, so you accept it once and it stays accepted across restarts and upgrades.
2. Enter:

| Field | Value |
|-------|--------|
| **Username** | `admin` (always — it is cosmetic, not a real user account) |
| **Password** | the controller API key (`NETRA_API_KEY` / Helm `auth.apiKey`) |

3. Get the password (API key) from the host or cluster:

```bash
# Preferred after deploy-remote / local install:
cat ~/.netra/api-key
# Same value is also in:
grep '^NETRA_API_KEY=' ~/.netra/env

# If you only have kubectl access:
kubectl -n netra-system get secret netra-auth \
  -o jsonpath='{.data.api-key}' | base64 -d; echo
```

The generated API key is 16 letters and digits, short enough to type or paste into
the password field (the agent key stays 64 characters; no one types it).
`scripts/deploy-remote.sh` **mints a new random key** on each deploy unless you
export `NETRA_API_KEY` yourself. It writes the key to `~/.netra/api-key` (mode
600) and `~/.netra/env` so `netractl status` works without hand-exporting —
see [`netractl.md`](netractl.md). Paste that string into the password field.

The login screen lists the read commands (the Secret with `kubectl`, the same with `sudo k3s kubectl` on a K3s host, and `~/.netra/api-key`, which only `scripts/deploy-remote.sh` writes) under **Don't have the key?**,
with copy buttons. A Helm install with no `auth.apiKey` / `auth.agentKey` generates random keys and keeps them on
upgrade; `helm template` and Argo CD cannot read the Secret, so set them (or `auth.existingSecret`) there.

The login screen shows "Connecting to `<host>`" so you can confirm the target.
The UI probes `/api/v1/fleet` with the bearer before opening the dashboard, so
a wrong key fails on the login screen instead of flashing an empty console.

## What the login actually does

Netra's controller has one shared bearer secret (`NETRA_API_KEY`, see
[Safety and persistence](install.md#safety-and-persistence)) — there is no
per-user account system in `netrad` today. The login screen is a **frontend
convenience gate**: the password you type is sent as that one bearer
token. The browser sends the bearer once to `POST /api/v1/session`,
and the controller answers with an HttpOnly session cookie (an expiry, a random
nonce and an HMAC, not the token itself). Later dashboard calls authenticate with that
cookie. The bearer is not stored in `localStorage` or `sessionStorage`. It
does not add a new server-side access-control layer — anyone who
can reach the controller's port can already load the unauthenticated static
UI shell (only the `/api/v1/*` calls require the bearer token) — it only
removes the friction of copy-pasting the token into the UI by hand.

Logging out (the exit-arrow icon button next to the theme toggle in the top nav) clears the session cookie,
revokes it on the controller and returns you to the login screen. If the controller ever rejects a request
with `401` (e.g. the API key was rotated on the controller since you signed
in), the dashboard automatically clears the cookie and returns you to
the login screen instead of showing a dead page.

## Session details

- The cookie is `netra_session`: `HttpOnly`, `SameSite=Strict`, `Path=/`, and `Secure` whenever the
  request arrived over TLS or with `X-Forwarded-Proto: https`. Its value is an expiry time, a random
  nonce and an HMAC keyed by the controller's API key, never the key itself.
- Logging out revokes that one cookie until it would have expired, so a copy of it stops working too.
  Only a digest is kept, in the state file, so the revocation survives a restart and an HA failover.
  Without `NETRA_STATE_FILE` it lasts as long as the process. Streams already open are not cut.
- A session lasts 12 hours, or longer with [Keep me signed in](#keep-me-signed-in). **Rotating `NETRA_API_KEY` invalidates every open session**, because the HMAC
  no longer verifies; the dashboard then returns to the login screen.
- The dashboard's WebSocket connections are same-origin and rely on the cookie sent with the handshake;
  the token is no longer put in the URL.
- A browser that still holds a `netra-token` from an older dashboard is migrated once: the token is
  exchanged for a session and removed from `localStorage`.
- Scripts and `netractl` keep using `Authorization: Bearer <key>`; only the browser flow changed.

## Keep me signed in

The sign-in page has a **Keep me signed in on this device** box, unticked by default. Ticked, the
session lasts 30 days from the sign-in (it is not extended by use). Leave it unticked on a shared
computer: whoever opens that browser is the Netra admin until the session ends.

- Set the number of days with `NETRA_SESSION_REMEMBER_DAYS` (Helm `auth.rememberDays`), from `0` to
  `365`. `0` removes the box. Any other value stops the controller at startup.
- The box is offered only over HTTPS (directly, or through a proxy that sends
  `X-Forwarded-Proto: https`) and only when the controller has a state file
  (`NETRA_STATE_FILE`; Helm `persistence.enabled`, on by default), so that a sign-out is still
  remembered after a restart.
- The browser keeps only the `netra_session` cookie, with the same `HttpOnly`, `Secure` and
  `SameSite=Strict` flags; the expiry and sign-in time are inside its signature. The API key is not
  stored by the dashboard. A password manager can still save it if you let it.
- It survives a controller restart or upgrade as long as the API key stays the same.
  `scripts/deploy-remote.sh` mints a new key on each deploy unless you export `NETRA_API_KEY`.

A remembered session ends when:

| Event | Effect |
|---|---|
| **Sign out** | Ends that browser's session, including any copy of its cookie. |
| Rotating `NETRA_API_KEY` | Ends every session. |
| Lowering the number of days | Ends sessions signed in longer ago than the new limit. |
| Setting it to `0` | Ends every remembered session. Raising it again restores those not yet expired, so rotate the key if a device was lost. |

Netra has no user accounts, roles or passwords of its own behind this form (the one sign-in is the API
key, as admin), so there is no per-user sign-out. For a lost or stolen device, rotate the key.
OIDC tokens and service credentials are bearer credentials and are not affected.

## Changing the key

Set `NETRA_API_KEY` (see [Standalone Helm install](install.md#standalone-helm-install) /
`scripts/deploy-remote.sh`) or the Helm chart's `auth.apiKey` value and redeploy. The
login form has nothing to keep in sync: the password you type is the key. Rotating the
key invalidates every open session. Treat the key with the same care as any admin secret,
and never leave a published or well-known value in place on a reachable controller.

## Netra is a Zyvor project

The dashboard uses Netra's own eye mark: the nav bar, the login screen and the
browser favicon all show it. Netra is [Zyvor](https://zyvor.dev)'s eBPF network observability
product ([Zyvor product page](https://zyvor.dev/netra)).
