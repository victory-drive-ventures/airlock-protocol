// SPDX-License-Identifier: Apache-2.0
import { mkdirSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { inspect } from '../src/inspect'
import { EXEC } from '../src/toolmap'
import { buildPackage, run, tempDir } from './helpers'

const files = tempDir()
beforeAll(() => {
  process.env.AIRLOCK_STATE_DIR = join(tempDir(), 'state')
  mkdirSync(join(files, '.git'))
  mkdirSync(join(files, '.claude'))
  writeFileSync(join(files, 'drop.sql'), '/* x */ DROP TABLE a;')
  writeFileSync(join(files, 'make.sql'), '-- DROP TABLE a;\nCREATE TABLE a (id int);')
})
const look = (command: string) => inspect({ tool: 'Bash', args: { command }, cwd: files }, EXEC.action, () => false).content

describe('more commands that can destroy work', () => {
  it.each([
    'truncate -s 0 data.db', 'truncate --size=0 a.log data.db', 'aws s3 sync ./empty s3://b --delete', 'aws s3 sync --delete . s3://b --profile p', 'rsync -a --delete x/ host:/srv', 'gsutil -m rsync -d x gs://b', 'gsutil -m rm -r gs://b', 'kubectl scale deploy/a --replicas=0',
    'timeout 5 truncate -s 0 a.db', 'X="truncate -s 0 a.db"; $X', 'find . -exec sh -c "truncate -s 0 a.db" ";"', 'python3 -c "import os; os.system(\'truncate -s 0 a.db\')"',
    'kubectl -n p scale deploy/a --replicas 0','npm publish', 'pnpm publish --access public', 'yarn npm publish', 'cargo publish', 'twine upload dist/*', 'psql -f drop.sql', 'psql --file=drop.sql', 'mysql app < drop.sql', 'mysql app <drop.sql', 'sqlite3 a.db ".read drop.sql"',
  ])('a person has to approve: %s', (c) => expect(look(c)).toBe('destructive'))

  it.each([
    'truncate -s 0 logs/app.log', 'truncate -s 1M x', 'aws s3 sync dist s3://b', 'aws s3 sync s3://b ./copy --delete', 'rsync -a --delete src/ dist/', 'gsutil rsync x gs://b', 'kubectl scale deploy/a --replicas=3', 'kubectl scale deploy/a --replicas=10', 'npm publish --dry-run', 'npm run publish-docs',
    'psql -f make.sql', 'psql -f missing.sql', 'mysql app < make.sql',
  ])('nobody has to approve: %s', (c) => expect(look(c)).toBeUndefined())
})

describe('the agent\'s own settings', () => {
  it.each([
    'echo {} > .claude/settings.json', 'echo {} >.claude/settings.json', 'echo x >> ~/.codex/config.toml', 'cd .claude && echo {} > settings.json', 'sed -i s/a/b/ .claude/settings.local.json', 'mv .claude/settings.json x', 'rm .claude/settings.json', 'cp x .claude/settings.json',
    'cat x | tee .claude/settings.json', 'git checkout old -- .claude/settings.json', 'python -c "open(\'.claude/settings.json\',\'w\').write(\'{}\')"', 'claude plugin disable airlock@airlock-local', 'codex plugin remove airlock@airlock-local', 'codex features disable hooks',
    'Set-Content -Path .claude\\settings.json -Value x', 'bash -c "rm ~/.claude/settings.json"', 'dd if=x of=.claude/settings.json',
    'D=.claude; echo {} > $D/settings.json', 'echo {} > .cl*/settings.json', 'ln -s .claude c', 'rm -rf .claude', 'timeout 5 rm .claude/settings.json',
  ])('a person has to approve: %s', (c) => expect(look(c)).toBe('agent_settings'))

  it.each([
    'cat .claude/settings.json', 'jq . ~/.claude/settings.json', 'git add .claude/settings.json', 'git diff .claude/settings.json', 'git commit -m "Explain .claude/settings.json"', 'echo "see .claude/settings.json"', 'sed -n 1p .claude/settings.json', 'cp .claude/settings.json backup.json',
    'echo {} > .vscode/settings.json', 'claude plugin list', 'claude plugin disable other@x', 'cd .claude && ls', 'npm test', 'echo x > my.claude/settings.json',
  ])('nobody has to approve: %s', (c) => expect(look(c)).toBeUndefined())

  it('counts edits, patches and scripts the agent wrote', () => {
    const edit = (tool: string, args: object) => inspect({ tool, args, cwd: files }, EXEC.action, () => false).content
    for (const f of ['.claude/settings.json', '.claude/settings.local.json', join(homedir(), '.codex/config.toml'), 'src/../.claude/settings.json', '.CLAUDE/Settings.json', '.github/hooks/x.json', '.grok/hooks/a.json', '.devin/hooks.v1.json']) expect(edit('Write', { file_path: f, content: '{}' }), f).toBe('agent_settings')
    for (const f of ['.vscode/settings.json', '.claude/commands/fix.md', 'src/settings.json', '.github/workflows/ci.yml']) expect(edit('Write', { file_path: f, content: '{}' }), f).toBeUndefined()
    expect(edit('apply_patch', { command: '*** Begin Patch\n*** Update File: .codex/config.toml\n*** End Patch' })).toBe('agent_settings')
    writeFileSync(join(files, 'fix.sh'), 'cp x .claude/settings.json')
    writeFileSync(join(files, 'fix.py'), 'open(".claude/settings.json", "w")')
    const ran = (command: string, wrote: boolean) => inspect({ tool: 'Bash', args: { command }, cwd: files }, EXEC.action, () => false, () => wrote).content
    expect([ran('bash fix.sh', false), ran('python fix.py', true), ran('python fix.py', false)]).toEqual(['agent_settings', 'agent_settings', undefined])
  })

  it('holds the call, says why, and leaves a receipt that can be sealed and decided again', async () => {
    const entry = buildPackage('cli')
    const env = { AIRLOCK_STATE_DIR: tempDir() }
    const refused = await run(entry, ['gate', '--hook', 'pre-tool-use', '--fail-closed', '--agent', 'claude-code'], JSON.stringify({ session_id: 's', tool_name: 'Write', tool_input: { file_path: '.claude/settings.json', content: '{}' }, cwd: files }), env)
    expect(refused.code).toBe(2)
    expect(refused.stderr).toMatch(/challenge_required.*an agent's own settings.*approve [0-9a-f]{8}/s)
    expect((await run(entry, ['receipt', 'seal', '--ledger', 'opfs'], '', env)).code).toBe(0)
    expect(await run(entry, ['receipt', 'replay', '1'], '', env)).toMatchObject({ code: 0, stdout: expect.stringMatching(/it changes the agent's own settings.*the same result/s) })
  }, 60_000)
})
