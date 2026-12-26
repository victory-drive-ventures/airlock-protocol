// SPDX-License-Identifier: Apache-2.0
// `airlock-mcp receipts --every-morning [HH:MM | off]`: asks this computer's own scheduler to run `receipts --daily`.
// Nothing calls this unless the person types it. It runs as that person, needs no administrator, starts no server and
// sends nothing. The schedule runs a copy in ~/.airlock/app, because the folder npx runs from can be cleared.
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, posix, win32 } from 'node:path'

const TASK = 'AirReceipts'
const LABEL = 'com.victorydriveventures.airreceipts'
export const COPIED = ['receipts.mjs', 'morning.mjs', 'receipts.html']

const xml = (s) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;')
const unit = (s) => `"${s.replaceAll('\\', '\\\\').replaceAll('"', '\\"').replaceAll('%', '%%').replaceAll('$', '$$$$')}"`

/** What to write and run on each system. It touches nothing, so every system's plan can be tested on any of them. */
export function plan(platform, { home, config, uid, node, script, time = '08:00' }) {
  const [hour, minute] = time.split(':')
  if (platform === 'win32') {
    const file = win32.join(win32.dirname(script), 'schedule.xml')
    // conhost --headless keeps a console window from flashing up. A missed morning runs at the next sign-in, also on battery.
    const text = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Opens your AirLock receipts from the last 24 hours. Turn off: airlock-mcp receipts --every-morning off</Description></RegistrationInfo>
  <Triggers><CalendarTrigger><StartBoundary>2026-01-01T${time}:00</StartBoundary><Enabled>true</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers>
  <Principals><Principal id="Author"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT5M</ExecutionTimeLimit></Settings>
  <Actions Context="Author"><Exec><Command>conhost.exe</Command><Arguments>${xml(`--headless "${node}" "${script}" receipts --daily`)}</Arguments></Exec></Actions>
</Task>
`
    return {
      files: [[file, Buffer.from(`\ufeff${text}`, 'utf16le')]],
      on: [['schtasks.exe', '/create', '/tn', TASK, '/xml', file, '/f']],
      isOn: ['schtasks.exe', '/query', '/tn', TASK],
      off: [['schtasks.exe', '/delete', '/tn', TASK, '/f']],
    }
  }
  if (platform === 'darwin') {
    const file = posix.join(home, 'Library/LaunchAgents', `${LABEL}.plist`)
    // Without AbandonProcessGroup, launchd would stop the browser start together with the script.
    const text = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>${LABEL}</string>
  <key>ProgramArguments</key><array>${[node, script, 'receipts', '--daily'].map((a) => `<string>${xml(a)}</string>`).join('')}</array>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>${Number(hour)}</integer><key>Minute</key><integer>${Number(minute)}</integer></dict>
  <key>AbandonProcessGroup</key><true/>
</dict></plist>
`
    return {
      files: [[file, text]],
      before: [['launchctl', 'bootout', `gui/${uid}/${LABEL}`]],
      on: [['launchctl', 'bootstrap', `gui/${uid}`, file]],
      isOn: file,
      off: [['launchctl', 'bootout', `gui/${uid}/${LABEL}`]],
    }
  }
  if (platform === 'linux') {
    const dir = posix.join(config || posix.join(home, '.config'), 'systemd/user')
    const [service, timer] = ['airreceipts.service', 'airreceipts.timer'].map((f) => posix.join(dir, f))
    // KillMode=process: the browser start outlives the script. Persistent=true: a missed morning runs at the next sign-in.
    return {
      files: [
        [service, `[Unit]\nDescription=Open AirLock receipts from the last 24 hours\n\n[Service]\nType=oneshot\nKillMode=process\nExecStart=${[node, script].map(unit).join(' ')} receipts --daily\n`],
        [timer, `[Unit]\nDescription=AirLock receipts every morning\n\n[Timer]\nOnCalendar=*-*-* ${time}:00\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n`],
      ],
      on: [['systemctl', '--user', 'daemon-reload'], ['systemctl', '--user', 'enable', 'airreceipts.timer'], ['systemctl', '--user', 'restart', 'airreceipts.timer']],
      isOn: timer,
      off: [['systemctl', '--user', 'disable', '--now', 'airreceipts.timer']],
      after: [['systemctl', '--user', 'daemon-reload']],
    }
  }
  return null
}

const run = ([command, ...args]) => {
  const r = spawnSync(command, args, { encoding: 'utf8', windowsHide: true, timeout: 20_000 })
  return { ok: r.status === 0, said: r.error?.code === 'ENOENT' ? `"${command}" was not found on this computer` : `${r.stderr || r.stdout || r.error?.message || ''}`.trim() }
}
const must = (command) => {
  const r = run(command)
  if (!r.ok) throw new Error(`the scheduler refused: ${r.said}`)
}
const put = (to, data) => {
  mkdirSync(dirname(to), { recursive: true })
  writeFileSync(`${to}.new`, data)
  renameSync(`${to}.new`, to)
}

/** Turns the schedule on, moves it to another time, or turns it off. Returns the exit code. */
export function everyMorning(choice = '08:00') {
  const time = /^([01]?\d|2[0-3]):([0-5]\d)$/.test(choice) ? choice.padStart(5, '0') : undefined
  if (!time && choice !== 'off') {
    console.error('usage: airlock-mcp receipts --every-morning [HH:MM | off]      for example 07:30 or 18:00')
    return 2
  }
  if (process.env.AIRLOCK_STATE_DIR?.trim()) throw new Error('the schedule reads ~/.airlock, but AIRLOCK_STATE_DIR points somewhere else. Schedule "receipts --daily" yourself, with that setting.')
  const app = join(homedir(), '.airlock', 'app', 'receipts')
  const p = plan(process.platform, { home: homedir(), config: process.env.XDG_CONFIG_HOME, uid: process.getuid?.(), node: process.execPath, script: join(app, 'receipts.mjs'), time })
  if (!p) throw new Error(`there is no schedule for ${process.platform}. Run "receipts --daily" from your own scheduler.`)
  const isOn = Array.isArray(p.isOn) ? run(p.isOn).ok : existsSync(p.isOn)
  if (!time) {
    if (!isOn) {
      console.log('The morning summary was not on.')
      return 0
    }
    p.off.forEach(must)
    for (const [file] of p.files) rmSync(file, { force: true })
    p.after?.forEach(run)
    console.log('The morning summary is off. Your receipts are untouched.')
    return 0
  }
  // From the scheduled copy itself there is nothing to copy.
  for (const f of COPIED) put(join(app, f), readFileSync(new URL(`./${f}`, import.meta.url)))
  for (const [file, data] of p.files) put(file, data)
  p.before?.forEach(run)
  p.on.forEach(must)
  console.log(`${isOn ? 'Updated' : 'Done'}. Your receipts from the last 24 hours will open in your browser every day at ${time}.
It opens nothing when your agents did nothing. If the computer is off or asleep at ${time}, it runs once when you are back.
Everything stays on this computer.
  Another time:  npx @victorydriveventures/airlock-mcp receipts --every-morning 07:30
  Turn it off:   npx @victorydriveventures/airlock-mcp receipts --every-morning off`)
  return 0
}
