# Operating Netra: logs, backup, upgrade, rollback, uninstall

For the day-2 jobs on a host run as systemd services, Compose or Quadlet (see [run-modes.md](run-modes.md)). Statements marked **measured** were observed on a Linux 7.0 kernel with the real binaries; **not tested** means read from code or unverified.

## What lives where

| What | Path | Kept by |
|---|---|---|
| Controller state: config, audit log, policy revisions, baselines | `/var/lib/netra/state.json` | controller (atomic replace) |
| Flow history, 7 days, capped at 100000 records | `/var/lib/netra/state.json.flows` | controller |
| Metrics and auto-capture | `/var/lib/netra/metrics`, `auto-capture` | controller |
| Single-controller lock | `/var/lib/netra/state.json.lock` | controller |
| Credentials | `/etc/netra/netrad.env`, `/etc/netra/netra-agent.env` (0600) | you |
| eBPF maps, pinned | `/sys/fs/bpf/netra` (82 pins) | kernel until reboot |
| Binaries and eBPF objects | `/usr/local/bin`, `/opt/netra/bpf` | install script |

The agent list in the console is **not** persisted. **Measured:** after a controller restart `/api/v1/agents` was empty, and the agent was back in under 20 seconds with no action. Do not read an empty list right after a restart as an outage.

Two controllers cannot share one state file; the second refuses to start (`state file is locked by another Netra controller`).

## Logs

Units log to the journal.

```bash
journalctl -u netrad -u netra-agent --since "1 hour ago"
journalctl -u netra-agent -p warning
```

A line `node isolation unavailable; continuing without it` is expected only where the program has no interface to attach to: `NETRA_INTERFACES` is unset and there is no default route. Run `netra-doctor` for host readiness (kernel, BTF, cgroup v2, memlock); it exits 2 and blocks the agent unit if a hard requirement fails.

## Backup and restore

Back up the controller while it runs or stopped:

```bash
sudo systemctl stop netrad                      # a stopped copy is the safest
sudo tar -C /var/lib -czf netra-state-$(date +%F).tgz netra
sudo tar -C /etc -czf netra-env-$(date +%F).tgz netra   # contains the keys: store it like a secret
sudo systemctl start netrad
```

Restore by stopping `netrad`, unpacking over `/var/lib/netra` (owner `netra`), and starting it. The eBPF pins are not data and need no backup.

**Not tested:** restoring into a different Netra version, and the state file's behaviour across a schema change (`schemaVersion` is stored in `state.json`; check the release notes first).

## Upgrade

1. Read the CHANGELOG for the target version.
2. Back up (above).
3. Build or fetch the new binaries and eBPF objects, then install them. The install script is safe to re-run; it keeps your env files:
   ```bash
   sudo ./scripts/install-systemd.sh install all
   ```
4. Restart the controller first, then agents: `sudo systemctl restart netrad && sudo systemctl restart netra-agent`.
5. Check `systemctl is-active netrad netra-agent`, `curl -s localhost:30870/readyz`, and that the agent returns to `/api/v1/agents`.

**Measured:** stopping the agent leaves the 82 pins in place, and starting it again over those pins succeeded with the same pin count and no new errors. So a restart does not need the pins removed.

**Not tested:** upgrading between releases that change a map layout. If an agent crash-loops after an upgrade with a map error, that is the case to suspect; remove the pins as below and restart.

## Rollback

Reinstall the previous binaries and objects the same way, restore the state backup taken before the upgrade, and restart. State written by a newer version may not load in an older one; the backup is what protects you.

## Uninstall

```bash
sudo ./scripts/install-systemd.sh uninstall all
```

This keeps the env files, `/var/lib/netra` and the pins. `--purge` removes all three. **Never use `--purge` on a host where another Netra agent (for example the cluster DaemonSet) uses `/sys/fs/bpf/netra`:** it deletes that agent's pinned maps. On a shared host give the second agent its own `NETRA_BPF_PIN` and remove only that directory.

Pins stay after a clean stop until reboot. To clear only your own: `sudo rm -r /sys/fs/bpf/netra` (never anything outside it; other pins may be Cilium's).
