#!/usr/bin/env bash
# Netra — version-sync gate (no root, no toolchain)
#
# The version string is duplicated with no single source of truth. This
# checks that every location that must move together agrees with
# cmd/netrad/main.go (the reference), so a bump that misses a file fails CI.
#
# scripts/deploy-remote.sh is not checked: it reads the version from
# cmd/netrad/main.go itself and builds, imports and installs under that tag.
#
# Usage:
#   ./scripts/check-version-sync.sh
set -euo pipefail

cd "$(dirname "$0")/.."

ref=$(sed -n 's/^const version = "\(.*\)"$/\1/p' cmd/netrad/main.go)
if [[ -z "$ref" ]]; then
  echo "check-version-sync: cannot read version from cmd/netrad/main.go" >&2
  exit 2
fi

fail=0
expect() { # expect <where> <found>
  if [[ "$2" != "$ref" ]]; then
    echo "MISMATCH  $1: '$2' (want '$ref')" >&2
    fail=1
  fi
}

# Every value found by a pattern must equal the reference; an empty result is
# also a failure so a renamed field cannot silently pass.
each() { # each <where> <file> <sed-expr>
  local where=$1 file=$2 expr=$3 found
  found=$(sed -n "$expr" "$file")
  if [[ -z "$found" ]]; then
    echo "MISSING   $where: no match in $file" >&2
    fail=1
    return
  fi
  while IFS= read -r v; do expect "$where" "$v"; done <<<"$found"
}

each "web/package.json"            web/package.json            's/^  "version": "\([^"]*\)".*/\1/p'
each "helm Chart version"          helm/netra/Chart.yaml       's/^version: "\{0,1\}\([^"]*\)"\{0,1\}$/\1/p'
each "helm Chart appVersion"       helm/netra/Chart.yaml       's/^appVersion: "\{0,1\}\([^"]*\)"\{0,1\}$/\1/p'
each "helm values tag"             helm/netra/values.yaml      's/^ *tag: "\{0,1\}\([^"]*\)"\{0,1\}$/\1/p'
each "internal/api/server.go"      internal/api/server.go      's/.*"version": "\([0-9][0-9.]*\)".*/\1/p'
each "internal/api/incident_bundle.go" internal/api/incident_bundle.go 's/^const controllerVersion = "\(.*\)"$/\1/p'
each "deploy image tags"           deploy/controller.yaml      's#.*image: ghcr.io/zyvorai/netra:\(.*\)$#\1#p'
each "deploy agent image tag"      deploy/agent.yaml           's#.*image: ghcr.io/zyvorai/netra-agent:\(.*\)$#\1#p'
each "compose controller tag"      deploy/compose/compose.yaml 's#.*image: ghcr.io/zyvorai/netra:\(.*\)$#\1#p'
each "compose agent tag"           deploy/compose/compose.yaml 's#.*image: ghcr.io/zyvorai/netra-agent:\(.*\)$#\1#p'
each "quadlet controller tag"      deploy/quadlet/netra-controller.container 's#^Image=ghcr.io/zyvorai/netra:\(.*\)$#\1#p'
each "quadlet agent tag"           deploy/quadlet/netra-agent.container 's#^Image=ghcr.io/zyvorai/netra-agent:\(.*\)$#\1#p'

# The install docs clone the release tag whose images the chart pulls.
for doc in README.md QUICKSTART.md docs/install.md deploy/README.md \
  website/docs/getting-started/quickstart.md docs/social/build-terminal-gif.py; do
  each "$doc clone tag" "$doc" 's#.*git clone --branch v\([0-9.]*\) https://github.com/zyvorai/zyvor-netra.*#\1#p'
done

# MCP Registry metadata (server.json) and the image that carries the ownership label.
each "cmd/netra-mcp/main.go"       cmd/netra-mcp/main.go       's/^const version = "\(.*\)"$/\1/p'
each "server.json version"         server.json                 's/^  "version": "\([^"]*\)".*/\1/p'
each "server.json package tag"     server.json                 's#.*"identifier": "ghcr.io/zyvorai/netra-mcp:\([^"]*\)".*#\1#p'
mcp_name=$(sed -n 's/^  "name": "\([^"]*\)".*/\1/p' server.json)
mcp_label=$(sed -n 's/^LABEL io.modelcontextprotocol.server.name="\([^"]*\)"$/\1/p' Dockerfile.mcp)
if [[ -z "$mcp_name" || "$mcp_name" != "$mcp_label" ]]; then
  echo "MISMATCH  Dockerfile.mcp label '$mcp_label' != server.json name '$mcp_name'" >&2
  fail=1
fi
desc=$(sed -n 's/^  "description": "\(.*\)",$/\1/p' server.json)
if [[ ${#desc} -gt 100 ]]; then
  echo "server.json description is ${#desc} chars (registry limit 100)" >&2
  fail=1
fi

# CHANGELOG must carry an entry for the reference version (or an Unreleased
# section that precedes it).
if ! grep -qE "^## \[?${ref//./\\.}\]?( |$)" CHANGELOG.md; then
  echo "MISSING   CHANGELOG.md: no '## ${ref}' heading" >&2
  fail=1
fi

if [[ $fail -ne 0 ]]; then
  echo "check-version-sync: FAILED (reference ${ref})" >&2
  exit 1
fi
echo "check-version-sync: ok (${ref})"
