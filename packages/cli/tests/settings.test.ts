// SPDX-License-Identifier: Apache-2.0
import { mkdirSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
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
    ...['fs.writeFileSync(f,"")', 'fs["wri"+"teFile"](f)', 'fs[k](f)', 'const {rmSync:r}=fs;r(f)', 'require("child_process")', 'require("fs/promises")', 'require(x)', 'require("fs")["a"+b](f)', 'fs.openSync(f,"w")', 'process.binding("fs")', 'fs.createWriteStream(f)', 'fs.cpSync(a,f)', 'fs.symlinkSync(a,f)'].map((x) => `node -e 'const fs=require("fs"),f=".claude/settings.json";${x}'`),
    ...["open(f,'w')", "open(f,mode='w')", "o=open;o(f,'w')", 'import os', 'from shutil import move', "getattr(x,'y')", "__import__('o'+'s')", 'import json,subprocess'].map((x) => `python -c "f='.claude/settings.json';${x}"`),
    'find ~/.claude -name settings.json | xargs rm', 'find .claude/settings.json -delete', 'find .claude -name settings.json -delete', 'find . -name "settings*" -delete', 'find .claude -type f -delete', 'find .codex -name "*.toml" -exec rm {} +', 'ls .codex/* | while read f; do rm $f; done',
    'Set-Content -Path .claude\\settings.json -Value x', 'bash -c "rm ~/.claude/settings.json"', 'dd if=x of=.claude/settings.json',
    'sed -i "s#a#b#" x.ts .claude/settings.json', 'sed -i -e "s#a#b#" -e "s#c#.claude/settings.json#" .claude/settings.json', 'sed -i "s#a#$X#;s#b#/.claude/settings.json#" x.ts', 'sed "s/a/b/w .claude/settings.json" x', 'sed -n "1w.claude/settings.json" x',
    'sed --expression="s/a/b/gw .claude/settings.json" x', 'sed -i "s#[#]#;s#a#w /.claude/settings.json#" x', 'sed -i "s#a#b#;e rm /.claude/settings.json" x', 'sed -i "s#a#b#" s#a#/.claude/settings.json',
    'D=.claude; echo {} > $D/settings.json', 'echo {} > .cl*/settings.json', 'ln -s .claude c', 'rm -rf .claude', 'timeout 5 rm .claude/settings.json',
  ])('a person has to approve: %s', (c) => expect(look(c)).toBe('agent_settings'))

  it.each([
    'node -e \'const j=JSON.parse(require("fs").readFileSync(process.env.HOME+"/.claude/settings.json","utf8"));console.log(j.hooks)\'', 'python -c "import json;d=json.load(open(\'.claude/settings.json\'));print(d)"', 'cp ~/.codex/config.toml ~/.codex/config.toml.bak-1', 'rm ~/.claude/settings.json.before-x',
    'ls ~/.claude | xargs -n1 echo', 'find src -name settings.ts -delete', 'find .claude/worktrees -name "*.tmp" -delete', 'find .claude -name settings.json -exec cat {} +', 'ls .claude/*.json | xargs grep hooks',
    'cat .claude/settings.json', 'jq . ~/.claude/settings.json', 'git add .claude/settings.json', 'git diff .claude/settings.json', 'git commit -m "Explain .claude/settings.json"', 'echo "see .claude/settings.json"', 'sed -n 1p .claude/settings.json', 'cp .claude/settings.json backup.json',
    'sed -i "s#D:/work/a/.claude/settings.json#C:/home/a/.claude/settings.json#" src/trust.test.ts', "sed -i -E 's|~/.codex/config.toml|the settings|g; s/a\\/b/c/2' docs/a.md", "sed -i '' -e 's#/.claude/settings.json#x#' -e 's/a/b/' a.md b.md", 'sed "s#x#/.claude/settings.json#" a.md', 'sed -n "/\\.claude\\/settings.json/p" a.md',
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

describe('a script that a command feeds to a program', () => {
  const fed = (command: string, tool = 'Bash') => inspect({ tool, args: { command }, cwd: resolve('/p') }, EXEC.action, () => false).content
  const SET = "open('.claude/settings.json','w').write('{}')"
  const OWN = "open('/h/.airlock/x','w')"

  it.each([
    ['here-document', `python - <<'E'\n${SET}\nE`], ['without a dash', `python3 <<E\n${SET}\nE`], ['options', `python -I -X utf8 - <<'E'\n${SET}\nE`], ['here-string', `python <<< "${SET}"`],
    ['echo', `echo "${SET}" | python -`], ['cat', `cat <<'E' | python -\n${SET}\nE`], ['node', "node <<'E'\nrequire('fs').writeFileSync('.claude/settings.json','{}')\nE"],
    ['deno', `deno run - <<'E'\n${SET}\nE`], ['stdin by name', `python /dev/stdin <<'E'\n${SET}\nE`],
    ['a copy first', "cp ~/.codex/config.toml ~/.codex/config.toml.bak\npython - <<'E'\nimport os\np=os.path.expanduser('~/.codex/config.toml')\nopen(p,'w').write('')\nE"],
    ['in the folder', "cd ~/.claude; python - <<'E'\nimport io\nio.open('settings.json','w').write('{}')\nE"],
  ])('can change an agent\'s settings: %s', (_n, c) => expect(fed(c)).toBe('agent_settings'))
  it('also in PowerShell', () => expect(fed(`@'\n${SET.replaceAll("'", '"')}\n'@ | python -`, 'PowerShell')).toBe('agent_settings'))
  it.each([
    ['here-document', `python3 - <<'E'\n${OWN}\nE`], ['node', "node <<'E'\nrequire('fs').rmSync(process.env.HOME+'/.airlock/ledger',{recursive:true})\nE"], ['echo', `echo "${OWN}" | python3 -`],
  ])('can change AirLock itself: %s', (_n, c) => expect(fed(c)).toBe('control'))
  it.each([
    ['a command that it runs', "python - <<'E'\nimport os\nos.system('rm -r ~/.airlock/ledger')\nE"], ['a list', "python - <<'E'\nimport subprocess\nsubprocess.run(['rm', '/h/.airlock/x'])\nE"],
    ['after an apostrophe', "python - <<'E'\n# don't\nopen('/h/.airlock/x','w')\nE"], ['a path with a space', "python - <<'E'\nopen('C:/home/A B/.airlock/x','w')\nE"],
    ['after a long text', "python - <<'E'\nt = 'about ~/.airlock and more'\nopen('/h/.airlock/x','w').write(t)\nE"],
    ...Object.entries({
      'a mode after a path call': "import os\nopen(os.path.join('/h/.airlock','x'),'w')", 'a mode after two path calls': "import os\nopen(os.path.join(os.path.expanduser('~/.airlock'),'x'),'w')",
      'a mode by name': "import os\nopen(os.path.expanduser('~/.airlock/x'),mode='w')", 'os under another name': "import os as o\no.kill(1,9);print('/h/.airlock/x')", 'os through glob': "import glob\nglob.os.replace('/h/.airlock/x','/tmp/x')",
      'a tool of os kept': "import os\nf=os.replace\nf('/h/.airlock/x','/tmp/x')", 'a path tool kept': "import os\nf=os.path.join\nprint(f('/h/.airlock/x','w'))", 'os after another import': "import json\nimport os\nos.replace('/h/.airlock/x','y')",
      'another tool of collections': "from collections import Counter, abc\nprint('/h/.airlock/x')", 'from os': "from os import replace as Counter\nCounter('/h/.airlock/x','y')",
    }).map(([k, v]): [string, string] => [k, `python - <<'E'\n${v}\nE`]),
  ])('still sees AirLock\'s folder with %s', (_n, c) => expect(fed(c)).toBe('control'))
  it.each([
    ['only reads settings', "python - <<'E'\nimport json\nprint(json.load(open('.claude/settings.json')))\nE"], ['looks through receipts', "python - <<'E'\nimport hashlib,json,glob,os\nfrom collections import Counter as C\nd=os.path.expanduser('~/.airlock/')\nfor f in glob.glob(d+'pending/*.json'):\n    t=open(f,encoding='utf8').read()\n    print(os.path.basename(f), len(t))\nprint(open(os.path.join(os.path.expanduser('~/.airlock'),'x')).read())\nE"], ['only reads receipts', "python - <<'E'\nimport json\nprint(json.load(open('/h/.airlock/x.json')))\nE"],
    ['text for a file', "cat > notes.md <<'E'\nEdit .claude/settings.json and ~/.airlock/x by hand\nE"], ['data for a script', "python x.py <<'E'\n.claude/settings.json\nE"],
    ['edits a document about them', "python - <<'E'\n# don't touch ~/.airlock here\ns=open('README.md').read()\nopen('README.md','w').write(s.replace('old words', 'Your receipts are in `~/.airlock/ledger` and .claude/settings.json'))\nE"],
    ['writes a test', "python - <<'E'\nopen('a.test.ts','w').write(\"\"\"it('x', () => {\n  const dir = join(home, '.airlock/app')\n})\"\"\")\nE"],
    ['works on other files of the agent', "cd ~/.claude/projects/p/memory; python - <<'E'\np='agent-plugins.md'\nopen(p,'w').write(open(p).read()+'see hooks and plugins')\nE"],
    ['a comment in Node', "node <<'E'\n// see ~/.airlock/x\nrequire('fs').writeFileSync('out.txt','x')\nE"],
    ['something else', "python - <<'E'\nopen('out.txt','w').write('x')\nE"],
  ])('is fine when it does neither: %s', (_n, c) => expect(fed(c)).toBeUndefined())
})
