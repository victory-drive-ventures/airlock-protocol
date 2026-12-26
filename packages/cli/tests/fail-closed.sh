#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Fail-closed checks from a POSIX shell (sh, bash, dash, zsh), against the built entrypoint. Run from anywhere:
#   sh packages/cli/tests/fail-closed.sh
# The PowerShell twin is fail-closed.ps1; keep the cases in step.
cd "$(dirname "$0")/../../.." || exit 1
entry=packages/mcp/dist/index.js
[ -f "$entry" ] || { echo "missing $entry: run npm run build:packages first"; exit 1; }
AIRLOCK_STATE_DIR=$(mktemp -d) || exit 1
trap 'rm -r "$AIRLOCK_STATE_DIR"' EXIT
export AIRLOCK_STATE_DIR AIRLOCK_FAIL_CLOSED=true AIRLOCK_TOOL_MAP= AIRLOCK_POLICY_WASM=
failed=0
check() { # name, wanted, got
  if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1 (wanted $2, got $3)"; failed=$((failed + 1)); fi
}
gate() { # name, payload, wanted exit code
  printf '%s' "$2" | node "$entry" gate --hook pre-tool-use --fail-closed
  check "$1" "$3" "$?"
}
gate 'allow: session_id' '{"tool_name":"Read","tool_input":{},"session_id":"a"}' 0
gate 'allow: requestState' '{"tool_name":"Read","tool_input":{},"requestState":"opaque"}' 0
gate 'deny: unknown tool' '{"tool_name":"nope","tool_input":{},"session_id":"a"}' 2
gate 'deny: malformed JSON' '{bad' 2
gate 'deny: empty input' '' 2
gate 'deny: no session' '{"tool_name":"Read","tool_input":{}}' 2
AIRLOCK_FAIL_CLOSED=false
gate 'deny: fail-open requested' '{"tool_name":"Read","tool_input":{},"session_id":"a"}' 2
AIRLOCK_FAIL_CLOSED=true

# The one-liner printed in plugins/README.md, taken from the file so the document cannot drift.
line=$(grep '^printf .*"tool_name"' plugins/README.md)
check 'README one-liner is present once' 1 "$(printf '%s\n' "$line" | grep -c tool_name)"
check 'README one-liner blocks' 'PASS: blocked' "$(eval "$line" 2>/dev/null)"

hash=$(node "$entry" receipt seal --ledger opfs)
check 'seal prints a 64-digit hash' 1 "$(printf '%s\n' "$hash" | grep -cE '^[0-9a-f]{64}$')"
[ "$failed" -eq 0 ] || { echo "$failed failed"; exit 1; }
echo 'all passed'
