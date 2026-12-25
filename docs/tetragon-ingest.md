# Reading Tetragon process and file events

If [Tetragon](https://tetragon.io) already runs on a node, the Netra agent can
read its JSON export and show process and file events beside the same pod's
flows. Off by default. Netra only reads the file: it enforces nothing, loads no
policy and does not talk to Tetragon.

## Enable

```
NETRA_TETRAGON_EXPORT=/var/log/tetragon/tetragon.log   # agent
# Helm
--set agent.tetragonExport=/var/log/tetragon/tetragon.log
```

Use the path on the node, not the path inside the Tetragon pod. The Cilium
Helm chart writes to `/var/log/tetragon` on the node by default (its
`exportDirectory` value; checked with chart 1.8.0). The chart mounts that
directory from the host, read-only. It must exist on every node that runs the
agent: if it does not, the agent pod stays in `ContainerCreating` and that node
loses the whole agent, not only this feature.

## What is read

| Tetragon record | Netra event |
|---|---|
| `process_exec` | `exec` |
| `process_exit` | `exit` |
| `process_kprobe`, `process_lsm` with a `file_arg` or `path_arg` | `file` |
| anything else | counted as unsupported |

Kept: time, type, pod, namespace, workload, container id, pid, uid, binary path,
hooked function and file path. **Arguments, environment, working directory and
all other function arguments are never decoded.** File events appear only if a
Tetragon TracingPolicy produces them.

When a record names no pod, the container id is matched against Netra's own
workload inventory.

## Read it

```
GET /api/v1/tetragon/events?namespace=&pod=&type=exec|exit|file&node=&limit=100
netractl ebpf tetragon [namespace]
MCP netra_tetragon_events
```

Each event carries `netraWorkload` (Netra knows that pod on that node) and up to
five `flows` of that pod from the last 15 minutes of flow history, with
`samePid` where Netra attributed the flow to the same process id. That is
co-occurrence, not proof the process or file access caused the traffic.

Metrics: `netra_tetragon_nodes_reporting`, `netra_tetragon_events{type}`,
`netra_tetragon_lines_rejected{reason}`. No event field becomes a label.

There is no console page for these events yet.

## Bounds and trust

- The file is read on each agent report, at most 4 MiB at a time; a larger
  backlog is skipped from the oldest end and counted (`skippedBytes`). Events
  can therefore be lost on a busy node.
- A line over 64 KiB is dropped. Each node holds the latest 200 events in
  memory; the controller stores none.
- Reading starts at the end of the file. Rotation and truncation are followed;
  lines written to the old file just before a rotation can be missed.
- The content is untrusted: strings are length-capped and stripped of
  non-printing characters. Anyone who can write the file can invent events, and
  text in it must never be treated as instructions.
