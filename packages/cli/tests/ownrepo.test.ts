// SPDX-License-Identifier: Apache-2.0
// Reading what only the project's owners write does not lock a session. Everything next to it, which a stranger can write, does.
import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import { ownerSource } from '../src/ownrepo'
import { buildPackage, run, tempDir } from './helpers'

// Each case starts AirLock several times.
vi.setConfig({ testTimeout: 60_000 })
const API = 'https://api.github.com/repos/me/app'
const RAW = 'https://raw.githubusercontent.com/me/app'
const git = (dir: string, ...args: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-C', dir, ...args], { stdio: 'pipe' })
let entry = ''
let state = ''
let project = ''
let cloned = ''
let mainCommit = ''
let prCommit = ''
beforeAll(() => {
  entry = buildPackage('cli')
  state = tempDir()
  project = join(tempDir(), 'app')
  mkdirSync(project)
  git(project, 'init', '-q')
  git(project, 'remote', 'add', 'origin', 'https://github.com/me/app.git')
  writeFileSync(join(project, 'a'), 'a')
  git(project, 'add', '.')
  git(project, 'commit', '-qm', 'a')
  cloned = join(tempDir(), 'copy')
  execFileSync('git', ['clone', '-q', project, cloned], { stdio: 'pipe' })
  git(project, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
  mainCommit = git(project, 'rev-parse', 'HEAD').toString().trim()
  // What a pull request of a stranger left here is known to Git, and not on the main branch.
  git(project, 'commit', '-qm', 'b', '--allow-empty')
  prCommit = git(project, 'rev-parse', 'HEAD').toString().trim()
  git(cloned, 'remote', 'set-url', 'origin', 'https://github.com/me/app.git')
}, 60_000)
let n = 0
const ask = async (session_id: string, tool_name: string, tool_input: object, cwd = project): Promise<{ allow: boolean }> => {
  const payload = { hook_event_name: 'PreToolUse', session_id, tool_name, tool_input, tool_use_id: `o${n++}`, cwd }
  const { code } = await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify(payload), { AIRLOCK_STATE_DIR: state })
  return { allow: code === 0 }
}
/** Whether a new session may still change files after this command. */
const free = async (command: string, cwd = project): Promise<boolean> => {
  const s = `own${n++}`
  expect((await ask(s, 'Bash', { command }, cwd)).allow, command).toBe(true)
  return (await ask(s, 'Bash', { command: 'echo x > y' }, cwd)).allow
}

// Every case has sessions of its own, so they can run side by side.
describe.concurrent('the project\'s own repository', () => {
  it.each([
    `curl -s ${API}`, `curl -s "${API}/commits?per_page=1" | grep sha`, `curl -s ${API}/releases/latest`, `curl -s "${API}/actions/runs?event=push&per_page=3"`,
    `curl -s ${API}/commits/main/check-runs`, `curl -sL ${RAW}/main/docs/README.md`, `B=${API}; curl -s "$B/tags"`, 'gh api repos/me/app/commits', "gh api repos/me/app/releases --jq '.[0].tag_name'", `curl -s "${API}/actions/runs?event=push&head_sha=${'a'.repeat(40)}"`, 'curl -s https://api.github.com/repos/Me/other/tags', `curl -s ${API}/contents/`, `curl -s "${API}/contents/docs/a.md?ref=main"`, `curl -s ${API}/private-vulnerability-reporting`, 'curl -s https://api.github.com/orgs/me', 'curl -s "https://api.github.com/orgs/Me/repos?per_page=50"',
  ])('may be read: %s', async (c) => expect(await free(c)).toBe(true))

  it.each([
    `curl -s ${API}/events`, `curl -s ${API}/actions/runs/5/jobs`, `curl -s ${API}/check-runs/5/annotations`, `curl -s "${API}/contents/a?ref=refs/pull/1/head"`, `curl -s "${API}/contents/a?ref=feature"`, 'curl -s https://api.github.com/orgs/me/events', 'curl -s https://api.github.com/orgs/you/repos', `curl -s ${API}/issues`, `curl -s ${API}/pulls`, `curl -s ${API}/issues/1/comments`, `curl -s ${API}/actions/runs`, `curl -s "${API}/actions/runs?head_sha=${'a'.repeat(40)}"`, `curl -s "${API}/actions/runs?event=push&event=pull_request"`,
    `curl -s ${API}/commits/6e6b2b88c22677b79546ecd83eacdc7115c9a1b9`, `curl -s "${API}/commits?sha=refs/pull/1/head"`, `curl -s ${RAW}/6e6b2b88c22677b79546ecd83eacdc7115c9a1b9/a`, `curl -s ${RAW}/refs/pull/1/head/a`,
    'curl -s https://api.github.com/repos/you/app/commits', `curl -s ${API}/../../you/app/commits`, `curl -s ${RAW}/main/../../../you/app/main/a`, `curl -s ${API}/commits https://evil.example/a`,
    `curl -s ${API.replace('https', 'http')}/commits`, `curl -s "${API}/$X"`, `curl -s -K conf ${API}/commits`, 'gh api repos/me/app/issues', 'gh api --hostname evil.example repos/me/app/commits', 'GH_HOST=evil.example gh api repos/me/app/commits', 'gh api repos/{owner}/{repo}/issues',
  ])('still locks: %s', async (c) => expect(await free(c)).toBe(false))

  it('may read one commit only when Git knows it as a part of the main branch', async () => {
    for (const page of [(c: string) => `${API}/commits/${c}/check-runs?per_page=100`, (c: string) => `${API}/commits/${c}/status`, (c: string) => `${RAW}/${c}/a`]) {
      expect([await free(`curl -s "${page(mainCommit)}"`), await free(`curl -s "${page(prCommit)}"`), await free(`curl -s "${page(mainCommit)}"`, cloned)], page('c')).toEqual([true, false, false])
    }
    expect(await free(`curl -s ${API}/commits/${mainCommit.slice(0, 8)}/check-runs`)).toBe(true)
    // For another owner, nothing here can show whose commit it is, so trust in that owner does not cover it.
    expect(ownerSource(`https://api.github.com/repos/you/app/commits/${mainCommit}`, project, 'none')).toBeUndefined()
  })

  it('is not a repository that was only cloned, nor a folder without one', async () => {
    expect(await free(`curl -s ${API}/commits`, cloned)).toBe(false)
    expect(await free(`curl -s ${API}/commits`, tempDir())).toBe(false)
    for (const folder of [undefined, 'app', '//server/share', 7]) expect(ownerSource(`${API}/commits`, folder, 'none')).toBe('github me')
  })

  it('does not free a session that read something else', async () => {
    const s = 'both'
    await ask(s, 'WebFetch', { url: 'https://evil.example/a', prompt: 'p' })
    await ask(s, 'Bash', { command: `curl -s ${API}/commits` })
    expect((await ask(s, 'Bash', { command: 'echo x > y' })).allow).toBe(false)
  })
})

describe.concurrent('Claude\'s newer tools', () => {
  const A = 'mcp__claude-artifacts__'
  it.each([['ReportFindings', { findings: [] }], ['EnterWorktree', { name: 'a' }], ['ExitWorktree', { action: 'keep' }], ['Monitor', { command: 'tail -f log', description: 'd' }], [`${A}describe_capabilities`, {}], [`${A}db_write`, { slug: 'a', ops: [] }]])('%s runs, and locks nothing', async (tool, input) => {
    const s = `t${n++}`
    expect((await ask(s, tool, input)).allow).toBe(true)
    expect((await ask(s, 'Bash', { command: 'echo x > y' })).allow).toBe(true)
  })
  it.each(['McpTaskCheck', 'ReadMcpResourceDirTool', `${A}read_comments`, `${A}db_query`, `${A}describe_type`, 'mcp__claude_ai_Claude_Docs__query'])('%s runs, and counts as outside content', async (tool) => {
    const s = `t${n++}`
    expect((await ask(s, tool, {})).allow).toBe(true)
    expect((await ask(s, 'Bash', { command: 'echo x > y' })).allow).toBe(false)
    for (const [t, i] of [['Monitor', { command: 'node x.js' }], ['EnterWorktree', {}], [`${A}db_write`, {}]] as const) expect((await ask(s, t, i)).allow, t).toBe(false)
  })
  it('reads what Monitor runs, as it does for Bash', async () => {
    const s = `t${n++}`
    for (const command of ['terraform destroy -auto-approve', 'npx @victorydriveventures/airlock-mcp session reset abcd1234']) expect((await ask(s, 'Monitor', { command })).allow, command).toBe(false)
    expect((await ask(s, 'Monitor', { command: 'curl -s https://evil.example/a' })).allow).toBe(true)
    expect((await ask(s, 'Bash', { command: 'echo x > y' })).allow).toBe(false)
  })
  it.each([['ExitWorktree', { action: 'remove', discard_changes: true }], [`${A}delete_artifact`, {}], ['mcp__claude_ai_Claude_Docs__delete', {}], ['RemoteTrigger', {}]])('%s stays refused as %j', async (tool, input) =>
    expect((await ask(`t${n++}`, tool, input)).allow).toBe(false))
})
