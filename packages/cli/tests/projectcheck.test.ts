// SPDX-License-Identifier: Apache-2.0
// Which commands count as a check of the project itself. Outside content may at most choose that one of them runs, never what it does.
import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, expect, it } from 'vitest'
import { readOnly } from '../src/readonly'
import { tempDir } from './helpers'

let top = ''
const slashed = (p: string) => p.replaceAll('\\', '/')
const check = (command: string, cwd = top) => readOnly({ tool: 'Bash', args: { command }, cwd, bash: true }, true)
beforeAll(() => {
  top = join(tempDir(), 'p')
  const names = ['test', 'test:unit', 'test:e2e:fast', 'lint', 'lint:fix', 'test:update', 'test:deploy', 'build:policy', 'build-and-push', 'verify', 'check', 'start', 'release']
  const scripts = Object.fromEntries(names.map((n) => [n, 'x']))
  for (const d of ['node_modules/.bin', 'src', 'policies', 'packages/a/src', 'packages/new', 'node_modules/evil', 'vendor/v', 'docs']) mkdirSync(join(top, d), { recursive: true })
  for (const t of ['vitest', 'jest', 'tsc', 'playwright', 'oxlint', 'prettier', 'evil']) writeFileSync(join(top, 'node_modules/.bin', t), '')
  for (const d of ['.', 'packages/a', 'packages/new', 'node_modules/evil', 'vendor/v']) writeFileSync(join(top, d, 'package.json'), JSON.stringify({ scripts }))
  for (const f of ['src/a.test.ts', 'policies/a.rego', 'docs/a.md', 'test_a.py']) writeFileSync(join(top, f), 'x')
  const git = (...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-C', top, ...a], { stdio: 'pipe' })
  git('init', '-q')
  git('add', '-f', 'package.json', 'src', 'policies', 'docs', 'test_a.py', 'packages/a', 'vendor', 'node_modules/evil')
  git('commit', '-qm', 'a')
  writeFileSync(join(top, 'src/new.test.ts'), '')
}, 60_000)

it.each([
  'npm test', 'npm run test:unit', 'npm run test:e2e:fast', 'npm run -s build:policy', 'npm run verify', 'npm run lint; npm test 2>&1 | tail -5', 'CI=1 npm run test:unit',
  'npx vitest run', 'npx vitest run src/a.test.ts', 'npx vitest run src/a.test.ts --reporter=dot', 'npx jest src/a.test.ts', 'npx playwright test', 'npx tsc -b', 'npx oxlint',
  'cargo test --workspace -q', 'opa test policies', 'opa test policies/', 'pytest -q test_a.py', 'cd packages/a && npm test', 'cd packages/a && npm run test:unit | tail -3',
])('may run: %s', (c) => expect(check(c)).toBe(true))

it('may run with the folder of the project written out, however it is spelled', () => {
  expect(check(`cd ${slashed(top)} && npm test`)).toBe(true)
  expect(check(`cd ${slashed(top)} && npm test`, slashed(top))).toBe(true)
  expect(check(`cd ${slashed(top)} && npm test`, join(top, 'packages', 'a'))).toBe(true)
})

it.each([
  // Scripts that do more than check, or that the project does not have.
  'npm run lint:fix', 'npm run test:update', 'npm run test:deploy', 'npm run build-and-push', 'npm run start', 'npm run release', 'npm run test:missing',
  // Words and settings that could choose other code.
  'npm test -- x', 'npm run test:unit -- --config=x', 'NODE_OPTIONS=x npm test', 'CI=x npm test', 'CI=1 NODE_OPTIONS=x npm test', '"CI=1" npm test', 'CI=1',
  'npx vitest run --config=a.test.ts', 'npx vitest run --config src/a.test.ts', 'npx vitest run --reporter=./src/a.test.ts', 'npx vitest', 'npx playwright test --ui', 'npx jest --setupFiles src/a.test.ts', 'npx -y vitest run', 'npx tsc -b x',
  // Files that Git does not know, or that are no tests.
  'npx vitest run src/new.test.ts', 'npx vitest run src/missing.test.ts', 'npx vitest run ../x/a.test.ts', 'npx vitest run docs/a.md', 'npx vitest run src/*.test.ts',
  // Other programs.
  'npx evil', 'npx missing', 'npx prettier --write .', 'cargo run', 'cargo test --config x', 'cargo test --manifest-path x', 'opa test /etc', 'opa test ../x', 'opa test missing', 'opa eval x', 'opa test policies -b', 'pytest -p x', 'pytest --rootdir=/x', 'pytest test_b.py',
  // Folders that hold someone else's code, or that say nothing about their checks.
  'cd node_modules/evil && npm test', 'cd vendor/v && npm test', 'cd packages/new && npm test', 'cd src && npm test', 'cd .. && npm test', 'cd packages/a || cd vendor/v; npm test',
  'npm test > x', 'npm test && rm x',
])('may not run: %s', (c) => expect(check(c)).toBe(false))

it('may not run in another repository, inside this one or next to it', () => {
  for (const at of [join(top, 'inner'), join(tempDir(), 'other')]) {
    execFileSync('git', ['init', '-q', at])
    writeFileSync(join(at, 'package.json'), JSON.stringify({ scripts: { test: 'x' } }))
    execFileSync('git', ['-C', at, 'add', '.'], { stdio: 'pipe' })
    expect([check(`cd ${slashed(at)} && npm test`), check('npm test', at)], at).toEqual([false, true])
  }
})

it('counts only when the caller knows that nothing from outside reached the files', () =>
  expect(readOnly({ tool: 'Bash', args: { command: 'npm run test:unit' }, cwd: top, bash: true })).toBe(false))
