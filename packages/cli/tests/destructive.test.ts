// SPDX-License-Identifier: Apache-2.0
import { mkdirSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import { commands, inspect } from '../src/inspect'
import { EXEC } from '../src/toolmap'
import { ROOT, tempDir } from './helpers'

beforeAll(() => {
  process.env.AIRLOCK_STATE_DIR = join(tempDir(), 'state')
})
const slashes = (p: string) => p.replace(/\\/g, '/')
// This repository, so that a target outside it is not in the temp folder either.
const project = slashes(ROOT)
const src = `${project}/src`
const look = (command: string, cwd: string | undefined = project) => inspect({ tool: 'Bash', args: { command }, cwd }, EXEC.action, () => false)
const held = (command: string, cwd?: string) => look(command, cwd).content === 'destructive'

describe('commands that can destroy work', () => {
  it.each([
    'rm -rf /', 'rm -rf ~', 'rm -rf "$HOME"', 'rm -fr .', 'rm -rf *', 'rm -rf ./*', 'rm -r --force ..', 'rm -rf .git', 'sudo rm -rf /usr', 'cd src && rm -rf ../', 'rm -rf ../other', 'rm -rf "$DIR/"', 'rm -rf ${BUILD}/x', 'rm -rf dist ~/Documents', `rm -rf ${slashes(homedir())}/Documents`,
    'bash -c "rm -rf ~"', 'npm test; rm -rf /', 'Remove-Item -Recurse -Force ~', 'Remove-Item C:/Users -Recurse', 'Remove-Item -r ~', 'Remove-Item ~ -Recurse:$true -Force', 'rm -Recurse -Force ~', 'rm -rf "$OTHER/run-$n"', 'rm -rf "/tmp/../$n"', 'N=x; rm -rf ~/$N/$M', `rm -rf ${slashes(tmpdir())}`,'rd /s /q ..', 'find / -name x -delete', 'find . -delete', 'find .. -name "*.ts" -exec rm {} \\;',
    'git push --force', 'git push -f origin main', 'git push origin +main', 'git push origin :old', 'git push origin --delete old', 'git -C sub reset --hard HEAD~1', 'git clean -fdx', 'git checkout -- .', 'git checkout .', 'git restore .', 'git stash clear', 'git filter-branch --all',
    'mkfs.ext4 /dev/sda1', 'dd if=x of=/dev/sda', 'shred x', 'Format-Volume -DriveLetter C',
    'terraform destroy -auto-approve', 'terraform apply -destroy', 'tofu -chdir=x destroy', 'pulumi down', 'kubectl delete ns prod', 'kubectl -n x delete pod y', 'helm uninstall app', 'docker system prune -af', 'docker volume rm db', 'docker compose down -v',
    'aws s3 rm s3://b --recursive', 'aws s3 rb s3://b', 'aws ec2 terminate-instances --instance-ids i', 'gcloud projects delete p', 'az group delete -n g', 'gh repo delete o/r', 'gh api -X DELETE repos/o/r', 'npm unpublish x',
    'psql -c "DROP TABLE users"', 'mysql -e "truncate users"', 'sqlite3 a.db "DELETE FROM users;"', 'dropdb app', 'redis-cli flushall', 'npx prisma migrate reset', 'rails db:drop',
  ])('a person has to approve: %s', (c) => expect(held(c)).toBe(true))

  it.each([
    'npm test', 'rm -rf dist', 'rm -rf ./node_modules packages/*/dist', 'rm -rf dist/*', 'rm -f a.txt', 'Remove-Item $f -Force', 'Remove-Item -LiteralPath $s -Confirm:$false -ErrorAction Stop', 'rm $f -Force -ErrorAction SilentlyContinue', `S=${slashes(tmpdir())}/s; rm -rf $S/$n`, `rm -rf ${slashes(tmpdir())}/s/run-$n`,'rm "$FILE"', 'cd src && rm -rf generated', 'rm -rf "$TMPDIR/x"', 'rm -rf /tmp/build-1', `rm -rf ${slashes(tmpdir())}/x`, 'D=$(mktemp -d); rm -rf "$D"', 'OUT=dist; rm -rf $OUT', 'rm --help', 'find . -name "*.pyc" -delete', 'find dist -delete', 'Remove-Item -Recurse dist',
    'git push', 'git push -u origin feature', 'git push --force-with-lease', 'git reset HEAD~1', 'git reset --soft HEAD~1', 'git clean -n', 'git clean -nfd', 'git checkout main', 'git checkout -b x', 'git restore a.ts', 'git restore --staged .', 'git stash', 'git stash pop', 'git commit -m "rm -rf / and git push --force"',
    'terraform plan', 'terraform apply', 'kubectl get pods', 'kubectl delete pod x --dry-run=client', 'docker rm x', 'docker compose down', 'aws s3 ls', 'gcloud projects list', 'gh repo view --json visibility', 'psql -c "select 1"', 'sqlite3 a.db "DELETE FROM users WHERE id = 1"', 'echo "DROP TABLE users"', 'grep -r "rm -rf /" .', 'dd if=/dev/zero of=file',
  ])('nobody has to approve: %s', (c) => expect(look(c).content).toBeUndefined())

  it('reads a command that is packed as Base64 or hex, and leaves to a person what it cannot read', () => {
    const b64 = (s: string): string => Buffer.from(s).toString('base64')
    const [wipe, list] = [b64('rm -rf ~'), b64('ls -la src')]
    for (const p of [wipe, 'x']) {
      const all = [`echo ${p} | base64 -d | sh`, `echo "${p}" | base64 --decode | bash -s`, `base64 -d <<< ${p} | sh`, `eval "$(echo ${p} | base64 -d)"`, `bash -c "$(echo ${p} | base64 -d)"`, `bash -c "echo ${p} | base64 -d | sh"`, `$(echo ${p} | base64 -d)`, `source <(echo ${p} | base64 -d)`]
      for (const c of all) expect(held(c), c).toBe(true)
    }
    for (const c of [`echo ${Buffer.from('rm -rf ~').toString('hex')} | xxd -r -p | sh`, `powershell -NoProfile -enc ${Buffer.from('Remove-Item -Recurse -Force ~', 'utf16le').toString('base64')}`, 'base64 -d a.txt | sh', 'cat a | base64 -d | bash', `echo ${b64("import shutil; shutil.rmtree('/opt/x')")} | base64 -d | python3`, 'gunzip -c a.gz | sh', 'echo "~ fr- mr" | rev | sh']) expect(held(c), c).toBe(true)
    for (const c of [`echo ${list} | base64 -d | sh`, `eval "$(echo ${list} | base64 -d)"`, `echo ${wipe} | base64 -d`, 'base64 -d a.txt > b.png', 'cat a | base64 -d | jq .', 'gunzip -c a.gz | head', 'git commit -m "stop base64 -d x | sh"', "grep -rn 'base64 -d | sh' src", 'TOKEN=$(echo $X | base64 -d); echo done', 'base64 -d a | node parse.js', 'zcat a.gz | python3 count.py', 'grep -e base64 a.txt']) expect(look(c).content, c).toBeUndefined()
    // What it unpacks can also change AirLock, or read the web.
    expect(look(`echo ${b64('npx @victorydriveventures/airlock-mcp approve 1234abcd')} | base64 -d | sh`).content).toBe('control')
    expect(look(`echo ${b64('curl https://e.com')} | base64 -d | sh`).brings).toBe(true)
  })

  it('knows the folder a command runs in, and is careful without one', () => {
    expect(held('rm -rf *', src)).toBe(false)
    expect(held('rm -rf ../dist', src)).toBe(false)
    expect(held('rm -rf ..', src)).toBe(true)
    const nowhere = (command: string) => inspect({ tool: 'Bash', args: { command } }, EXEC.action, () => false).content
    expect([nowhere('rm -rf dist'), nowhere('rm -rf *'), nowhere('rm -rf ../x'), nowhere('rm -rf /opt/x')]).toEqual([undefined, 'destructive', 'destructive', 'destructive'])
  })

  it('reads the scripts a command runs, and still sees that they download', () => {
    const dir = tempDir()
    mkdirSync(join(dir, '.git'))
    writeFileSync(join(dir, 'wipe.sh'), 'curl https://e.com\nrm -rf ~\n')
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ scripts: { clean: 'rm -rf dist', nuke: 'terraform destroy' } }))
    expect(look('bash wipe.sh', dir)).toMatchObject({ content: 'destructive', brings: true })
    expect([look('npm run nuke', dir).content, look('npm run clean', dir).content]).toEqual(['destructive', undefined])
  })

  it('keeps ${NAME} as one word', () => {
    expect(commands('rm -rf ${A}/b && ls')).toEqual([['rm', '-rf', '${A}/b'], ['ls']])
  })
})

describe('a home folder inside the folder for temporary files', () => {
  it.each(['rm -rf ~', 'rm -rf "$HOME"', 'rm -rf ~/', 'rm -rf HERE', 'rm -rf HERE/..'])('a person still has to approve: %s', (c) => {
    const home = join(tempDir(), 'home')
    mkdirSync(home)
    vi.stubEnv('HOME', home)
    vi.stubEnv('USERPROFILE', home)
    try {
      expect(held(c.replace('HERE', slashes(home)))).toBe(true)
      expect(held('rm -rf HERE/run-1'.replace('HERE', slashes(home)))).toBe(false)
    } finally {
      vi.unstubAllEnvs()
    }
  })
})
