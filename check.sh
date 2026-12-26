#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Checks the published AirLock package on this computer: that it blocks what it should, and that its receipts verify.
# Usage: sh check.sh [package.tgz]     (also works with bash 3.2 and zsh; needs Node 20.19 or later)
# Without a file it downloads the published package. Either way it must be the newest published package in
# releases/airlock-mcp.json, or the one that AIRLOCK_VERSION names.
# It uses a temporary home folder, so it never touches a real ~/.airlock. No agent, account or token is needed.
set -u
here=$(cd "$(dirname "$0")" && pwd)
found=$(node "$here/check-version.cjs") || exit 1
VERSION=${found%% *}
INTEGRITY=${found#* sha512-}

work=$(mktemp -d "${TMPDIR:-/tmp}/airlock check.XXXXXX") || exit 1
trap 'chmod -R u+rwx "$work" 2>/dev/null; rm -rf "$work"' EXIT
failed=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; failed=$((failed + 1)); }
expect() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected $2, got $3)"; fi; }

echo "System: $(uname -sm), Node $(node --version), temp folder $work"
tgz="$work/victorydriveventures-airlock-mcp-$VERSION.tgz"
if [ -n "${1:-}" ]; then cp "$1" "$tgz" || exit 1; fi
cd "$work" || exit 1
[ -f "$tgz" ] || npm pack --silent "@victorydriveventures/airlock-mcp@$VERSION" >/dev/null || { echo 'FAIL  download'; exit 1; }
expect 'the package is the one that was tested for release' "$INTEGRITY" "$(openssl dgst -sha512 -binary "$tgz" | openssl base64 -A)"
[ "$failed" -eq 0 ] || exit 1
npm install --silent --no-audit --no-fund --ignore-scripts --prefix "$work/pkg" "$tgz" || { echo 'FAIL  install'; exit 1; }
bin="$work/pkg/node_modules/.bin/airlock-mcp"

HOME="$work/home"; export HOME; mkdir "$HOME"
unset AIRLOCK_STATE_DIR AIRLOCK_TOOL_MAP AIRLOCK_POLICY_WASM CODEX_HOME
AIRLOCK_FAIL_CLOSED=true; export AIRLOCK_FAIL_CLOSED

# gate <name> <expected exit code> <hook input>
gate() {
  printf '%s' "$3" | "$bin" gate --hook pre-tool-use --fail-closed >"$work/out" 2>"$work/err"
  expect "$1" "$2" "$?"
}
gate 'allows a file read' 0 '{"tool_name":"Read","tool_input":{},"session_id":"a"}'
gate 'allows a command before any web read' 0 '{"tool_name":"Bash","tool_input":{"command":"echo hi"},"session_id":"a"}'
gate 'allows a web read' 0 '{"tool_name":"WebFetch","tool_input":{"url":"https://example.test"},"session_id":"a"}'
gate 'blocks a command after a web read' 2 '{"tool_name":"Bash","tool_input":{"command":"echo hi"},"session_id":"a"}'
gate 'does not block another session' 0 '{"tool_name":"Bash","tool_input":{"command":"echo hi"},"session_id":"b"}'
gate 'blocks an unknown tool' 2 '{"tool_name":"nope","tool_input":{},"session_id":"a"}'
gate 'blocks malformed JSON' 2 '{bad'
gate 'blocks empty input' 2 ''
gate 'blocks a call with no session' 2 '{"tool_name":"Read","tool_input":{}}'
AIRLOCK_FAIL_CLOSED=false
gate 'blocks when fail-open is requested' 2 '{"tool_name":"Read","tool_input":{},"session_id":"a"}'
AIRLOCK_FAIL_CLOSED=true

# A client that never finishes writing must be refused at the deadline, not waited for.
sleep 6 | AIRLOCK_GATE_TIMEOUT_MS=1000 "$bin" gate --hook pre-tool-use --fail-closed >/dev/null 2>"$work/err"
expect 'blocks when the input never ends' 2 "$?"

# State that cannot be written must be a refusal. Root ignores folder permissions, so root skips this one.
if [ "$(id -u)" -ne 0 ]; then
  mkdir "$work/locked"; chmod 500 "$work/locked"
  AIRLOCK_STATE_DIR="$work/locked"; export AIRLOCK_STATE_DIR
  gate 'blocks when its folder cannot be written' 2 '{"tool_name":"Read","tool_input":{},"session_id":"a"}'
  unset AIRLOCK_STATE_DIR
else
  echo 'SKIP  blocks when its folder cannot be written (running as root)'
fi

expect 'only this user can open ~/.airlock' 'drwx------' "$(ls -ld "$HOME/.airlock" | cut -c1-10)"
expect 'no receipt is readable by other users' '' "$(find "$HOME/.airlock" -type f \( -perm -040 -o -perm -004 \))"

"$bin" receipt seal --ledger opfs >"$work/sealed" 2>"$work/err"; expect 'seals the receipts' 0 "$?"
"$bin" receipt verify --ledger opfs >"$work/verified" 2>"$work/err"; expect 'the sealed receipts verify' 0 "$?"
expect 'seal and verify print the same fingerprint' "$(cat "$work/sealed")" "$(cat "$work/verified")"
"$bin" receipts --no-open >/dev/null 2>&1; expect 'writes the receipt page' 0 "$?"
expect 'the receipt page exists' yes "$([ -s "$HOME/.airlock/view/receipts.html" ] && echo yes || echo no)"

# Connect a project whose path has a space, then run the hook exactly as it was installed.
mkdir "$work/my project"
"$bin" connect devin --project "$work/my project" >"$work/connect" 2>&1; expect 'connects a project' 0 "$?"
cat >"$work/find-hook.cjs" <<'EOF'
const hooks = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'))
const found = []
const walk = (v) => {
  if (v === null || typeof v !== 'object') return
  if (typeof v.command === 'string' && v.command.includes(' gate ')) found.push(v.command)
  Object.values(v).forEach(walk)
}
walk(hooks)
if (found.length) console.log(found[0])
EOF
hook=$(node "$work/find-hook.cjs" "$work/my project/.devin/hooks.v1.json")
if [ -n "$hook" ]; then
  printf '%s' '{"tool_name":"nope","tool_input":{},"session_id":"c"}' | sh -c "$hook" >"$work/hookout" 2>&1
  code=$?
  if [ "$code" -eq 2 ] || grep -Eq '"(decision|permissionDecision)": *"(block|deny)"' "$work/hookout"; then
    pass 'the installed hook blocks'
  else
    fail "the installed hook blocks (exit $code: $(cat "$work/hookout"))"
  fi
else
  fail 'the installed hook was found'
fi

# Last, because it damages the ledger on purpose.
ledger="$HOME/.airlock/ledger/airlock-ledger.ndjson"
sed 's/ALLOW/DENY/' "$ledger" >"$work/edited"
if cmp -s "$ledger" "$work/edited"; then
  fail 'the tamper check changed the ledger'
else
  cat "$work/edited" >"$ledger"
  "$bin" receipt verify --ledger opfs >/dev/null 2>&1; expect 'an edited receipt is detected' 1 "$?"
fi

if [ "$failed" -ne 0 ]; then echo "$failed failed"; exit 1; fi
echo 'All passed'
