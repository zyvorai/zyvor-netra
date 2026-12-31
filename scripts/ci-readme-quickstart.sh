#!/usr/bin/env bash
# Netra — run the README's Quickstart, as written, on a real cluster.
#
# The commands are the bash blocks of README.md's "## Quickstart" section, so
# they cannot drift from what users copy. Only two edits are made, and each must
# match exactly once: the clone takes the commit under test instead of the
# published main branch, and the foreground port-forward goes to the background.
#
# The README's prerequisite for kind, bpffs on every node, is met here first.
#
# Needs: a kind cluster as the current context, kind, helm, kubectl, docker, curl.
# If the images for the chart's version are not published yet (between a version
# bump and the end of its release run), they are built here and loaded into kind,
# and a warning says that users cannot install that version yet.
#
# Usage:
#   KIND_CLUSTER=netra-ci ./scripts/ci-readme-quickstart.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CLUSTER="${KIND_CLUSTER:-netra-ci}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

script="$(awk '/^## /{section = ($0 == "## Quickstart")} section && /^```/{code = ($0 == "```bash"); next} section && code' "$ROOT/README.md")"
[[ -n "$script" ]] || { echo "no bash blocks under '## Quickstart' in README.md" >&2; exit 1; }

# replace OLD NEW: edit the one place OLD appears, or fail so this script is updated.
replace() {
  local rest="${script#*"$1"}"
  if [[ "$script" != *"$1"* || "$rest" == *"$1"* ]]; then
    echo "README quickstart changed: expected exactly one '$1', update $0" >&2
    exit 1
  fi
  script="${script%%"$1"*}$2${rest}"
}

version="$(sed -n 's/^appVersion: "\(.*\)"$/\1/p' "$ROOT/helm/netra/Chart.yaml")"
replace "git clone --branch v${version} https://github.com/zyvorai/zyvor-netra.git" "git clone -q '$ROOT' zyvor-netra"
# shellcheck disable=SC2016 # expanded when the generated script runs
replace 'kubectl -n netra-system port-forward svc/netra 30870:30870' \
  'kubectl -n netra-system port-forward svc/netra 30870:30870 >port-forward.log 2>&1 &
pf=$!; trap '\''kill "$pf" 2>/dev/null'\'' EXIT
for _ in $(seq 1 30); do curl -ksf -o /dev/null https://127.0.0.1:30870/healthz && break; sleep 1; done'

for spec in netra:Dockerfile netra-agent:Dockerfile.agent; do
  image="ghcr.io/zyvorai/${spec%%:*}:${version}"
  if ! docker manifest inspect "$image" >/dev/null 2>&1; then
    echo "::warning::$image is not published: the README quickstart cannot pull it until the release run finishes. Testing a local build."
    docker build -f "$ROOT/${spec#*:}" -t "$image" "$ROOT"
    kind load docker-image "$image" --name "$CLUSTER"
  fi
done

# A kind node may have no bpffs (the README says to mount it); the agent pins its maps there.
for node in $(kind get nodes --name "$CLUSTER"); do
  docker exec "$node" sh -c 'mountpoint -q /sys/fs/bpf && echo "bpffs: already mounted" ||
    { mount -t bpf bpf /sys/fs/bpf && echo "bpffs: was missing, mounted"; }'
done

# The checks after the README's own commands: what the text promises.
script+='
[[ "$(curl -ks -o /dev/null -w "%{http_code}" https://127.0.0.1:30870/api/v1/status)" == 401 ]]
curl -ksSf https://127.0.0.1:30870/ | grep -qi "<div id=\"root\""
password="$(kubectl -n netra-system get secret netra-auth -o jsonpath="{.data.api-key}" | base64 -d)"
curl -ksSf -H "Authorization: Bearer $password" https://127.0.0.1:30870/api/v1/whoami | grep -q "\"role\":\"admin\""
kubectl -n netra-system rollout status daemonset/netra-agent --timeout=5m'

cd "$work"
bash -euxo pipefail -c "$script"
echo "README quickstart passed"
