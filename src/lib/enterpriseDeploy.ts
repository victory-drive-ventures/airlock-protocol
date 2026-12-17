// SPDX-License-Identifier: Apache-2.0
import { CONTEXTS, classifyTool, toProxyMap, validateToolMap, wrapConfig, type ProxyToolMap } from './mcpImport'
import type { CatalogServer } from './marketplace'

/**
 * Enterprise rollout artifacts for corporate-managed endpoints.
 *
 * AirLock wraps every approved stdio MCP server in the policy proxy, and the
 * agent client is locked to exactly that set through its managed MCP policy.
 * The managed file locations and keys below follow the Claude Code
 * managed-MCP documentation (managed-mcp.json grants exclusive control;
 * allowManagedMcpServersOnly / allowedMcpServers / deniedMcpServers live in
 * managed-settings.json). Other MCP clients need their own equivalent.
 */

export type Platform = 'windows' | 'macos' | 'linux'

export interface PlatformSpec {
  id: Platform
  label: string
  mdm: string
  /** Where the agent client reads managed policy files. */
  managedDir: string
  /** Where AirLock itself is installed (read-only for users). */
  installDir: string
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
    installDir: 'C:\\Program Files\\AirLock',
    stateDir: '${LOCALAPPDATA}/AirLock',
    scriptName: 'Install-AirLock.ps1',
  },
  {
    id: 'macos',
    label: 'macOS',
    mdm: 'Jamf Pro policy script or any MDM',
    managedDir: '/Library/Application Support/ClaudeCode',
    installDir: '/Library/Application Support/AirLock',
    stateDir: '${HOME}/Library/Application Support/AirLock',
    scriptName: 'install-airlock.sh',
  },
  {
    id: 'linux',
    label: 'Linux & WSL',
    mdm: 'Ansible, Puppet, Chef or your fleet tool',
    managedDir: '/etc/claude-code',
    installDir: '/opt/airlock',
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

/** managed-settings.json: ignore user/project allowlists, allow only the wrapped commands, deny revoked servers by name. */
export function managedSettingsJson(approved: CatalogServer[], blocked: CatalogServer[], platform: Platform) {
  const mcp = managedMcpJson(approved, platform).mcpServers as Record<string, { command: string; args: string[] }>
  return {
    allowManagedMcpServersOnly: true,
    allowedMcpServers: Object.values(mcp).map((s) => ({ serverCommand: [s.command, ...s.args] })),
    deniedMcpServers: blocked.map((s) => ({ serverName: s.id })),
  }
}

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
    { dir: 'managed' as const, file: 'managed-settings.json', json: managedSettings },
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

function windowsScript(spec: PlatformSpec, files: EmbeddedFile[], pin: string, posture: Posture): string {
  const checks = [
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
New-Item -ItemType Directory -Force -Path $Dir, $Managed | Out-Null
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

function posixScript(spec: PlatformSpec, files: EmbeddedFile[], pin: string, posture: Posture): string {
  const mdm =
    posture.requireMdm && spec.id === 'macos'
      ? `profiles status -type enrollment 2>/dev/null | grep -q 'MDM enrollment: Yes' || { echo 'airlock: device posture: not MDM-enrolled. Nothing was installed.' >&2; exit 1; }`
      : posture.requireMdm
        ? '# Linux has no standard MDM enrollment check: gate this script in your fleet tool instead.'
        : '# MDM enrollment check disabled by policy.'
  const edr = posture.edrProcess
    ? `pgrep -x '${posture.edrProcess}' >/dev/null 2>&1 || { echo 'airlock: device posture: EDR sensor ${posture.edrProcess} is not running. Nothing was installed.' >&2; exit 1; }`
    : '# No EDR sensor required by policy.'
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
${mdm}
${edr}

# 1. Refuse to install a policy other than the one this console approved.
if command -v sha256sum >/dev/null 2>&1; then GOT=$(sha256sum "$SRC/policy.wasm"); else GOT=$(shasum -a 256 "$SRC/policy.wasm"); fi
GOT=\${GOT%% *}
[ "$GOT" = "$PIN" ] || { echo "airlock: policy.wasm SHA-256 mismatch: expected $PIN, got $GOT. Nothing was installed." >&2; exit 1; }

# 2. Install the proxy, policy and its runtime dependency (root-owned, read-only for users).
umask 022
mkdir -p "$DIR" "$MANAGED"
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
