// SPDX-License-Identifier: Apache-2.0
// The morning schedule. These tests never touch a real scheduler: they check each system's plan, and the refusals.
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { COPIED, plan } from '../../../scripts/morning.mjs'
import { ROOT, tempDir } from '../../cli/tests/helpers'

const command = (env: Record<string, string>, ...args: string[]) =>
  spawnSync(process.execPath, [join(ROOT, 'scripts/receipts.mjs'), 'receipts', ...args], { encoding: 'utf8', env: { ...process.env, AIRLOCK_STATE_DIR: '', ...env } })

describe('receipts --every-morning', () => {
  it('Windows: runs hidden, on battery, after a missed morning, and without extra rights', () => {
    const p = plan('win32', { home: 'C:\\Users\\a&b', node: 'C:\\Program Files\\nodejs\\node.exe', script: 'C:\\Users\\a&b\\.airlock\\app\\receipts\\receipts.mjs', time: '07:05' })!
    const [file, data] = p.files[0]!
    const xml = (data as Buffer).toString('utf16le')
    expect(xml.startsWith('\ufeff<?xml')).toBe(true)
    expect(xml).toContain('T07:05:00<')
    expect(xml).toContain('--headless &quot;C:\\Program Files\\nodejs\\node.exe&quot; &quot;C:\\Users\\a&amp;b\\.airlock\\app\\receipts\\receipts.mjs&quot; receipts --daily')
    for (const s of ['<StartWhenAvailable>true', '<DisallowStartIfOnBatteries>false', '<RunLevel>LeastPrivilege', '<LogonType>InteractiveToken']) expect(xml).toContain(s)
    expect(p.on).toEqual([['schtasks.exe', '/create', '/tn', 'AirReceipts', '/xml', file, '/f']])
  })

  it('Linux: a user timer that catches up, with awkward paths kept literal', () => {
    const p = plan('linux', { home: '/home/a', node: '/opt/no de/$x/50%/node', script: '/home/a/r.mjs', time: '18:30' })!
    const [[service, unit], [timer, when]] = p.files as [[string, string], [string, string]]
    expect([service, timer]).toEqual(['/home/a/.config/systemd/user/airreceipts.service', '/home/a/.config/systemd/user/airreceipts.timer'])
    expect(unit).toContain('ExecStart="/opt/no de/$$x/50%%/node" "/home/a/r.mjs" receipts --daily\n')
    expect(unit).toContain('KillMode=process')
    expect(when).toContain('OnCalendar=*-*-* 18:30:00\nPersistent=true')
    expect(plan('linux', { home: '/home/a', config: '/cfg', node: 'n', script: 's' })!.files[0]![0]).toBe('/cfg/systemd/user/airreceipts.service')
    expect([...p.on, ...p.off].every((c) => c[0] === 'systemctl' && c[1] === '--user')).toBe(true)
  })

  it('macOS: a launch agent for this person only', () => {
    const p = plan('darwin', { home: '/Users/a', uid: 501, node: '/n&n/node', script: '/Users/a/r.mjs', time: '08:05' })!
    const [file, text] = p.files[0] as [string, string]
    expect(file).toBe('/Users/a/Library/LaunchAgents/com.victorydriveventures.airreceipts.plist')
    expect(text).toContain('<string>/n&amp;n/node</string><string>/Users/a/r.mjs</string><string>receipts</string><string>--daily</string>')
    expect(text).toContain('<key>Hour</key><integer>8</integer><key>Minute</key><integer>5</integer>')
    expect(p.on).toEqual([['launchctl', 'bootstrap', 'gui/501', file]])
  })

  it('schedules nothing for a wrong time, extra words, another state folder or an unknown system', () => {
    const home = tempDir()
    const at = { HOME: home, USERPROFILE: home }
    for (const bad of ['24:00', '8', '08:60', 'noon', '08:00 & calc']) expect(command(at, '--every-morning', bad).status, bad).toBe(2)
    expect(command(at, '--every-morning', '08:00', '--no-open').status).toBe(2)
    expect(command({ ...at, AIRLOCK_STATE_DIR: home }, '--every-morning').stderr).toContain('AIRLOCK_STATE_DIR')
    expect(existsSync(join(home, '.airlock'))).toBe(false)
    expect(plan('aix', { home: '/', node: 'n', script: 's' })).toBeNull()
  })

  it('copies every file the schedule needs', () => {
    expect(COPIED).toEqual(['receipts.mjs', 'morning.mjs', 'receipts.html'])
  })
})
