// SPDX-License-Identifier: Apache-2.0
import { CONTEXTS, classifyTool, toProxyMap, validateToolMap, wrapConfig, type ProxyToolMap } from './mcpImport'
import type { CatalogServer } from './marketplace'
import { version as AIRLOCK_VERSION } from '../../packages/mcp/package.json'

/**
 * Enterprise rollout artifacts for corporate-managed endpoints. Two separate parts:
 *
 * `buildHookRollout`: runs `airlock-mcp connect claude-code --managed`, so AirLock checks every tool call in Claude Code.
 *
 * `buildRollout`: an optional lock on which MCP servers may start. AirLock wraps every approved stdio MCP server in the policy proxy, and the
 * agent client is locked to exactly that set through its managed MCP policy.
 * The managed file locations and keys below follow the Claude Code
 * managed-MCP documentation (managed-mcp.json grants exclusive control;
 * allowManagedMcpServersOnly / allowedMcpServers / deniedMcpServers live in
 * a managed-settings.d file of its own, so a company's other settings stay). Other MCP clients need their own equivalent.
 */

export type Platform = 'windows' | 'macos' | 'linux'

export interface PlatformSpec {
  id: Platform
  label: string
  mdm: string
  /** Where the agent client reads managed policy files. */
  managedDir: string
  /** Where the MCP proxy is installed (read-only for users). */
  installDir: string
  /** Where `connect claude-code --managed` puts AirLock. It never shares a folder with the proxy. */
  hookDir: string
  /** Per-user writable folder for receipts and the published verification key. */
  stateDir: string
  scriptName: string
}

export const PLATFORMS: PlatformSpec[] = [
  {
    id: 'windows',
    label: 'Windows',
    mdm: 'Intune Win32 app or Group Policy',
    managedDir: 'C:\\Program Files\\ClaudeCode',
    installDir: 'C:\\Program Files\\AirLockProxy',
    hookDir: 'C:\\Program Files\\AirLock',
    stateDir: '${LOCALAPPDATA}/AirLock',
    scriptName: 'Install-AirLock.ps1',
  },
  {
    id: 'macos',
    label: 'macOS',
    mdm: 'Jamf Pro policy script or any MDM',
    managedDir: '/Library/Application Support/ClaudeCode',
    installDir: '/Library/Application Support/AirLockProxy',
    hookDir: '/Library/Application Support/AirLock',
    stateDir: '${HOME}/Library/Application Support/AirLock',
    scriptName: 'install-airlock.sh',
  },
  {
    id: 'linux',
    label: 'Linux & WSL',
    mdm: 'Ansible, Puppet, Chef or your fleet tool',
    managedDir: '/etc/claude-code',
    installDir: '/opt/airlock-proxy',
    hookDir: '/opt/airlock',
    stateDir: '${HOME}/.local/state/airlock',
    scriptName: 'install-airlock.sh',
  },
]

export function platformSpec(id: Platform): PlatformSpec {
  return PLATFORMS.find((p) => p.id === id) ?? PLATFORMS[0]
}

const SAFE_NAME = /[^A-Za-z0-9_-]/g
export const mapFileName = (server: string) => `airlock.${server.replace(SAFE_NAME, '_')}.map.json`

/**
 * The enterprise tool map for one catalogue server: the session is always
 * treated as having read untrusted content (the strictest posture), and
 * amount limits come from the server's own context.
 */
export function enterpriseToolMap(server: CatalogServer): ProxyToolMap {
  const limit = CONTEXTS.find((c) => c.id === server.context)?.limit ?? 0
  return toProxyMap(
    server.tools.map((t) => ({
      tool: { server: server.id, name: t.name, description: t.description, inferred: false },
      mapping: classifyTool(t, { context: server.context, sessionTainted: true, limit }),
    })),
  )
}

const fwd = (p: string) => p.replace(/\\/g, '/')

/** managed-mcp.json: the only MCP servers a managed endpoint may launch, each wrapped by the AirLock proxy. */
export function managedMcpJson(approved: CatalogServer[], platform: Platform) {
  const spec = platformSpec(platform)
  const { config } = wrapConfig(
    approved.map((s) => ({ name: s.id, transport: 'stdio' as const, command: s.command, args: s.args })),
    fwd(spec.installDir),
  )
  for (const entry of Object.values(config.mcpServers) as { env?: Record<string, string> }[]) {
    entry.env = { ...(entry.env ?? {}), AIRLOCK_STATE_DIR: spec.stateDir }
  }
  return config
}

/** The managed settings of the MCP lock: ignore user/project allowlists, allow only the wrapped commands, deny revoked servers by name. */
export function managedSettingsJson(approved: CatalogServer[], blocked: CatalogServer[], platform: Platform) {
  const mcp = managedMcpJson(approved, platform).mcpServers as Record<string, { command: string; args: string[] }>
  return {
    allowManagedMcpServersOnly: true,
    allowedMcpServers: Object.values(mcp).map((s) => ({ serverCommand: [s.command, ...s.args] })),
    deniedMcpServers: blocked.map((s) => ({ serverName: s.id })),
  }
}

/** Its own file, so that neither the company's settings nor AirLock's hooks are overwritten. */
export const MCP_DROP_IN = 'managed-settings.d/60-airlock-mcp.json'

export interface RolloutBundle {
  managedMcp: string
  managedSettings: string
  maps: { file: string; json: string; problems: string[] }[]
  script: string
}

const HEX64 = /^[0-9a-f]{64}$/
const PROCESS_NAME = /^[A-Za-z0-9._-]{1,64}$/

/** Device posture the installer checks before it changes anything. */
export interface Posture {
  /** Refuse to install unless the device is enrolled in MDM (Windows: Intune/MDM enrollment; macOS: MDM profile). */
  requireMdm: boolean
  /** Optional EDR sensor that must be running (Windows service name, or macOS/Linux process name). */
  edrProcess?: string
}

/** Everything an endpoint team needs to push one policy version to a fleet. */
export function buildRollout(args: {
  approved: CatalogServer[]
  blocked: CatalogServer[]
  platform: Platform
  policySha256: string
  posture?: Posture
}): RolloutBundle {
  const { approved, blocked, platform } = args
  const posture = args.posture ?? { requireMdm: true }
  if (!HEX64.test(args.policySha256)) throw new Error('policySha256 must be 64 lowercase hex characters')
  if (posture.edrProcess && !PROCESS_NAME.test(posture.edrProcess)) throw new Error('edrProcess must be a plain service or process name')
  const managedMcp = JSON.stringify(managedMcpJson(approved, platform), null, 2)
  const managedSettings = JSON.stringify(managedSettingsJson(approved, blocked, platform), null, 2)
  const maps = approved.map((s) => {
    const map = enterpriseToolMap(s)
    return { file: mapFileName(s.id), json: JSON.stringify(map, null, 2), problems: validateToolMap(map) }
  })
  const files = [
    ...maps.map((m) => ({ dir: 'install' as const, file: m.file, json: m.json })),
    { dir: 'managed' as const, file: 'managed-mcp.json', json: managedMcp },
    { dir: 'managed' as const, file: MCP_DROP_IN, json: managedSettings },
  ]
  const script =
    platform === 'windows'
      ? windowsScript(platformSpec(platform), files, args.policySha256, posture)
      : posixScript(platformSpec(platform), files, args.policySha256, posture)
  return { managedMcp, managedSettings, maps, script }
}

type EmbeddedFile = { dir: 'install' | 'managed'; file: string; json: string }

const VERIFY_NOTE = [
  'Verify on a managed endpoint (from the agent client documentation):',
  '  claude mcp list            -> shows only the AirLock-wrapped servers',
  '  claude mcp add --transport http test https://example.com/mcp',
  '                             -> must fail: enterprise MCP configuration is active',
]

/** Shared by both Windows scripts. Intune starts a 32-bit PowerShell, which sees another registry: say so instead of failing oddly. */
function windowsChecks(posture: Posture): string {
  return [
    `if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell: %SystemRoot%\\Sysnative\\WindowsPowerShell\\v1.0\\powershell.exe. Nothing was installed.' }`,
    posture.requireMdm
      ? `$mdm = Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Enrollments' -ErrorAction SilentlyContinue |
  Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ProviderID -eq 'MS DM Server' }
if (-not $mdm) { throw 'Device posture: not MDM-enrolled. Nothing was installed.' }`
      : '# MDM enrollment check disabled by policy.',
    posture.edrProcess
      ? `$edr = Get-Service -Name '${posture.edrProcess}' -ErrorAction SilentlyContinue
if (-not $edr -or $edr.Status -ne 'Running') { throw 'Device posture: EDR sensor ${posture.edrProcess} is not running. Nothing was installed.' }`
      : '# No EDR sensor required by policy.',
  ].join('\n')
}

function windowsScript(spec: PlatformSpec, files: EmbeddedFile[], pin: string, posture: Posture): string {
  const checks = windowsChecks(posture)
  const write = files
    .map((f) => {
      const target = f.dir === 'install' ? '$Dir' : '$Managed'
      // Single-quoted here-string: nothing inside is expanded. JSON never starts a line with '@.
      return `[IO.File]::WriteAllText((Join-Path ${target} '${f.file}'), @'\n${f.json}\n'@, $Utf8)`
    })
    .join('\n')
  return `#Requires -RunAsAdministrator
<#
  AirLock enterprise rollout for Windows (${spec.mdm}).
  Package this script with airlock-mcp-proxy.mjs, policy.wasm and node_modules/
  from the AirLock release, and run it as SYSTEM. Re-running it is safe.
#>
$ErrorActionPreference = 'Stop'
$Src     = $PSScriptRoot
$Dir     = '${spec.installDir}'
$Managed = '${spec.managedDir}'
$Pin     = '${pin}'
$Utf8    = New-Object System.Text.UTF8Encoding $false   # JSON without a BOM

# 0. Device posture: only managed, protected endpoints get AirLock.
${checks}

# 1. Refuse to install a policy other than the one this console approved.
$got = (Get-FileHash -Algorithm SHA256 (Join-Path $Src 'policy.wasm')).Hash.ToLowerInvariant()
if ($got -ne $Pin) { throw "policy.wasm SHA-256 mismatch: expected $Pin, got $got. Nothing was installed." }

# 2. Install the proxy, policy and its runtime dependency.
New-Item -ItemType Directory -Force -Path $Dir, (Join-Path $Managed 'managed-settings.d') | Out-Null
Copy-Item -Force (Join-Path $Src 'airlock-mcp-proxy.mjs'), (Join-Path $Src 'policy.wasm') $Dir
Copy-Item -Recurse -Force (Join-Path $Src 'node_modules') $Dir

# 3. Tool maps and the client's managed MCP policy.
${write}

# 4. Users can run AirLock but never change it. Well-known SIDs: Administrators, SYSTEM, Users.
foreach ($p in @($Dir, $Managed)) {
  icacls $p /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /T /Q | Out-Null
}

Write-Output 'AirLock installed. Policy ${pin.slice(0, 12)}... pinned.'
${VERIFY_NOTE.map((l) => `# ${l}`).join('\n')}
`
}

function posixChecks(posture: Posture, spec: PlatformSpec): string {
  const mdm =
    posture.requireMdm && spec.id === 'macos'
      ? `profiles status -type enrollment 2>/dev/null | grep -q 'MDM enrollment: Yes' || { echo 'airlock: device posture: not MDM-enrolled. Nothing was installed.' >&2; exit 1; }`
      : posture.requireMdm
        ? '# Linux has no standard MDM enrollment check: gate this script in your fleet tool instead.'
        : '# MDM enrollment check disabled by policy.'
  const edr = posture.edrProcess
    ? `pgrep -x '${posture.edrProcess}' >/dev/null 2>&1 || { echo 'airlock: device posture: EDR sensor ${posture.edrProcess} is not running. Nothing was installed.' >&2; exit 1; }`
    : '# No EDR sensor required by policy.'
  return `${mdm}\n${edr}`
}

function posixScript(spec: PlatformSpec, files: EmbeddedFile[], pin: string, posture: Posture): string {
  const checks = posixChecks(posture, spec)
  const write = files
    .map((f) => {
      const target = f.dir === 'install' ? '$DIR' : '$MANAGED'
      // Quoted delimiter: the heredoc body is written verbatim, with no expansion.
      return `cat > "${target}/${f.file}" <<'AIRLOCK_EOF'\n${f.json}\nAIRLOCK_EOF\nchmod 0644 "${target}/${f.file}"`
    })
    .join('\n')
  return `#!/bin/sh
# AirLock enterprise rollout for ${spec.label} (${spec.mdm}).
# Package this script with airlock-mcp-proxy.mjs, policy.wasm and node_modules/
# from the AirLock release, and run it as root. Re-running it is safe.
set -eu
SRC=$(cd "$(dirname "$0")" && pwd)
DIR='${spec.installDir}'
MANAGED='${spec.managedDir}'
PIN='${pin}'

[ "$(id -u)" -eq 0 ] || { echo 'airlock: run as root' >&2; exit 1; }

# 0. Device posture: only managed, protected endpoints get AirLock.
${checks}

# 1. Refuse to install a policy other than the one this console approved.
if command -v sha256sum >/dev/null 2>&1; then GOT=$(sha256sum "$SRC/policy.wasm"); else GOT=$(shasum -a 256 "$SRC/policy.wasm"); fi
GOT=\${GOT%% *}
[ "$GOT" = "$PIN" ] || { echo "airlock: policy.wasm SHA-256 mismatch: expected $PIN, got $GOT. Nothing was installed." >&2; exit 1; }

# 2. Install the proxy, policy and its runtime dependency (root-owned, read-only for users).
umask 022
mkdir -p "$DIR" "$MANAGED/managed-settings.d"
cp "$SRC/airlock-mcp-proxy.mjs" "$SRC/policy.wasm" "$DIR/"
rm -rf "$DIR/node_modules" && cp -R "$SRC/node_modules" "$DIR/"

# 3. Tool maps and the client's managed MCP policy.
${write}

chown -R 0:0 "$DIR" "$MANAGED"
chmod -R go-w "$DIR" "$MANAGED"

echo "AirLock installed. Policy \${PIN%\${PIN#????????????}}... pinned."
${VERIFY_NOTE.map((l) => `# ${l}`).join('\n')}
`
}

export interface HookRollout {
  script: string
  /** Intune: a custom detection script. It says "installed" only for this version. */
  detect: string
  install: string
  uninstall: string
}

const SERVICE = /^[a-z0-9][a-z0-9-]{0,63}$/

/**
 * The rollout for every tool call. It downloads one exact version of the package into a folder that only administrators can
 * write to, compares its policy with the approved one, and only then runs the package's own installer.
 */
export function buildHookRollout(args: { platform: Platform; policySha256: string; posture?: Posture; services?: string[]; version?: string }): HookRollout {
  const { platform, policySha256, services = [], version = AIRLOCK_VERSION } = args
  const posture = args.posture ?? { requireMdm: true }
  if (!HEX64.test(policySha256)) throw new Error('policySha256 must be 64 lowercase hex characters')
  if (posture.edrProcess && !PROCESS_NAME.test(posture.edrProcess)) throw new Error('edrProcess must be a plain service or process name')
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error('version must be an exact release')
  if (!services.every((s) => SERVICE.test(s))) throw new Error('services must be names from the directory')
  const spec = platformSpec(platform)
  const flags = `connect claude-code --managed${services.length ? ` --services ${services.join(',')}` : ''}`
  const pkg = '@victorydriveventures/airlock-mcp'
  if (platform === 'windows') {
    const powershell = 'C:\\Windows\\Sysnative\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -ExecutionPolicy Bypass -File'
    return {
      install: `${powershell} ${spec.scriptName}`,
      uninstall: `${powershell} ${spec.scriptName} -Remove`,
      detect: `# AirLock ${version}: detected only when this version and its Claude Code hooks are both here.
$version = Get-Content '${spec.hookDir}\\VERSION' -ErrorAction SilentlyContinue
if ($version -eq '${version}' -and (Test-Path '${spec.managedDir}\\managed-settings.d\\50-airlock.json')) { Write-Output 'AirLock ${version}'; exit 0 }
exit 1
`,
      script: `#Requires -RunAsAdministrator
<#
  AirLock ${version} for Claude Code on Windows, for everyone on the computer (${spec.mdm}).
  Needs Node.js 20.19 or later in C:\\Program Files\\nodejs, and access to registry.npmjs.org.
  Re-running it is safe. To uninstall: -Remove
#>
param([switch]$Remove)
$ErrorActionPreference = 'Stop'

if ($Remove) {
  # The hooks first: without their files they would refuse every call.
  Remove-Item -Force '${spec.managedDir}\\managed-settings.d\\50-airlock.json' -ErrorAction SilentlyContinue
  if (Test-Path '${spec.hookDir}\\VERSION') { Remove-Item -Recurse -Force '${spec.hookDir}' }
  Write-Output 'AirLock removed. Receipts stay in each person''s .airlock folder.'
  exit 0
}

# 0. Device posture: only managed, protected endpoints get AirLock.
${windowsChecks(posture)}

$Node = 'C:\\Program Files\\nodejs\\node.exe'
$Npm  = 'C:\\Program Files\\nodejs\\npm.cmd'
if (-not (Test-Path $Node) -or -not (Test-Path $Npm)) { throw 'Node.js is not installed for the whole computer. Nothing was installed.' }

# 1. Download one exact version, into a folder that only administrators can write to.
$Tmp = Join-Path 'C:\\Program Files' ('AirLockSetup-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $Tmp | Out-Null
try {
  # npm and Node write notes to the error stream, which is not a failure. Their exit codes are checked instead.
  $ErrorActionPreference = 'Continue'
  & $Npm install --prefix $Tmp --ignore-scripts --no-audit --no-fund --registry https://registry.npmjs.org/ '${pkg}@${version}'
  $code = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  if ($code -ne 0) { throw 'The download failed. Nothing was installed.' }
  $Dist = Join-Path $Tmp 'node_modules\\@victorydriveventures\\airlock-mcp\\dist'

  # 2. Refuse a policy other than the one this console approved.
  $got = (Get-FileHash -Algorithm SHA256 (Join-Path $Dist 'policy.wasm')).Hash.ToLowerInvariant()
  if ($got -ne '${policySha256}') { throw "policy.wasm SHA-256 mismatch: got $got. Nothing was installed." }

  # 3. AirLock's own installer. It proves that the gate refuses an unsafe command before it changes anything.
  $ErrorActionPreference = 'Continue'
  & $Node (Join-Path $Dist 'index.js') ${flags.replace(/ (\S*,\S*)$/, " '$1'")}
  $code = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  if ($code -ne 0) { throw 'AirLock was not installed.' }
} finally {
  Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
}
`,
    }
  }
  return {
    install: `sh ${spec.scriptName}`,
    uninstall: `sh ${spec.scriptName} --remove`,
    detect: `#!/bin/sh
# AirLock ${version}: succeeds only when this version and its Claude Code hooks are both here.
[ "$(cat '${spec.hookDir}/VERSION' 2>/dev/null)" = '${version}' ] && [ -f '${spec.managedDir}/managed-settings.d/50-airlock.json' ] && echo 'AirLock ${version}'
`,
    script: `#!/bin/sh
# AirLock ${version} for Claude Code on ${spec.label}, for everyone on the computer (${spec.mdm}).
# Needs Node.js 20.19 or later, owned by root, and access to registry.npmjs.org.
# Run it as root. Re-running it is safe. To uninstall: --remove
set -eu
[ "$(id -u)" -eq 0 ] || { echo 'airlock: run as root' >&2; exit 1; }

if [ "\${1:-}" = '--remove' ]; then
  # The hooks first: without their files they would refuse every call.
  rm -f '${spec.managedDir}/managed-settings.d/50-airlock.json'
  if [ -f '${spec.hookDir}/VERSION' ]; then rm -rf '${spec.hookDir}'; fi
  echo "AirLock removed. Receipts stay in each person's .airlock folder."
  exit 0
fi

# 0. Device posture: only managed, protected endpoints get AirLock.
${posixChecks(posture, spec)}

# Fleet tools start with a short PATH. These are the usual places for a Node.js that everyone shares.
PATH="$PATH:/usr/local/bin:/opt/homebrew/bin"
command -v node >/dev/null && command -v npm >/dev/null || { echo 'airlock: Node.js is not installed for the whole computer. Nothing was installed.' >&2; exit 1; }

# 1. Download one exact version, into a folder that only root can open.
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
npm install --prefix "$TMP" --ignore-scripts --no-audit --no-fund --registry https://registry.npmjs.org/ '${pkg}@${version}' || { echo 'airlock: the download failed. Nothing was installed.' >&2; exit 1; }
DIST="$TMP/node_modules/${pkg}/dist"

# 2. Refuse a policy other than the one this console approved.
if command -v sha256sum >/dev/null 2>&1; then GOT=$(sha256sum "$DIST/policy.wasm"); else GOT=$(shasum -a 256 "$DIST/policy.wasm"); fi
GOT=\${GOT%% *}
[ "$GOT" = '${policySha256}' ] || { echo "airlock: policy.wasm SHA-256 mismatch: got $GOT. Nothing was installed." >&2; exit 1; }

# 3. AirLock's own installer. It proves that the gate refuses an unsafe command before it changes anything.
node "$DIST/index.js" ${flags}
`,
  }
}
