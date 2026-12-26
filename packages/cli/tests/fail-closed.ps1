# SPDX-License-Identifier: Apache-2.0
# Fail-closed checks from PowerShell, against the built entrypoint. Run from anywhere:
#   powershell -NoProfile -File packages/cli/tests/fail-closed.ps1
$ErrorActionPreference = 'Continue'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$entry = Join-Path $root 'packages/mcp/dist/index.js'
$state = Join-Path ([IO.Path]::GetTempPath()) ('airlock-ps-' + [guid]::NewGuid().ToString('N'))
$saved = @{}
foreach ($n in 'AIRLOCK_STATE_DIR', 'AIRLOCK_FAIL_CLOSED', 'AIRLOCK_TOOL_MAP', 'AIRLOCK_POLICY_WASM') { $saved[$n] = [Environment]::GetEnvironmentVariable($n) }
$env:AIRLOCK_STATE_DIR = $state; $env:AIRLOCK_FAIL_CLOSED = 'true'; $env:AIRLOCK_TOOL_MAP = ''; $env:AIRLOCK_POLICY_WASM = ''
$script:failed = 0
function Assert-That([string]$Name, [bool]$Ok) {
  if ($Ok) { "PASS  $Name" } else { "FAIL  $Name"; $script:failed++ }
}
function Assert-Gate([string]$Name, [string]$Payload, [int]$Expected) {
  $Payload | node $entry gate --hook pre-tool-use --fail-closed
  $code = $LASTEXITCODE
  Assert-That "$Name (exit $code)" ($code -eq $Expected)
}
Push-Location $root
try {
  Assert-Gate 'allow: session_id' '{"tool_name":"Read","tool_input":{},"session_id":"a"}' 0
  Assert-Gate 'allow: requestState' '{"tool_name":"Read","tool_input":{},"requestState":"opaque"}' 0
  Assert-Gate 'deny: unknown tool' '{"tool_name":"nope","tool_input":{},"session_id":"a"}' 2
  Assert-Gate 'deny: malformed JSON' '{bad' 2
  Assert-Gate 'deny: empty input' '' 2
  Assert-Gate 'deny: no session' '{"tool_name":"Read","tool_input":{}}' 2
  $env:AIRLOCK_FAIL_CLOSED = 'false'
  Assert-Gate 'deny: fail-open requested' '{"tool_name":"Read","tool_input":{},"session_id":"a"}' 2
  $env:AIRLOCK_FAIL_CLOSED = 'true'

  # The one-liner printed in plugins/README.md, taken from the file so the document cannot drift.
  $line = Get-Content (Join-Path $root 'plugins/README.md') -Encoding UTF8 | Where-Object { $_ -match '^''\{"tool_name".*LASTEXITCODE' }
  Assert-That 'README one-liner is present once' (@($line).Count -eq 1)
  try { $said = Invoke-Expression @($line)[0] } catch { $said = "$_" }
  Assert-That "README one-liner: $said" ($said -eq 'PASS: blocked')

  $hash = node $entry receipt seal --ledger opfs
  Assert-That "seal prints a hash: $hash" (($LASTEXITCODE -eq 0) -and ($hash -match '^[0-9a-f]{64}$'))
} finally {
  Pop-Location
  foreach ($n in $saved.Keys) { [Environment]::SetEnvironmentVariable($n, $saved[$n]) }
  if (Test-Path $state) { Remove-Item -Recurse -Force $state }
}
if ($script:failed) { "$($script:failed) failed"; exit 1 }
'all passed'
