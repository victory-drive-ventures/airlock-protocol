// SPDX-License-Identifier: Apache-2.0
// Keeps this computer from falling asleep by itself while the phone's page runs. The screen can still turn off and lock: only the
// computer behind it goes on. Each system has its own program for this. It ends with AirLock, also when AirLock is ended by force,
// and changes no setting. A laptop whose lid is closed, or that a person puts to sleep, sleeps all the same.
import { spawn, type ChildProcess } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'

/** ES_CONTINUOUS and ES_SYSTEM_REQUIRED, without ES_DISPLAY_REQUIRED. It lasts until this PowerShell ends, which is when its input closes. */
const WINDOWS = `$k = Add-Type -PassThru -Name Awake -Namespace AirLock -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint flags);'
if ($k::SetThreadExecutionState([uint32]2147483649) -eq 0) { exit 1 }
[Console]::Out.WriteLine('awake')
[void][Console]::In.ReadToEnd()`

/** The program for this system, or undefined when it has none. */
export function keeper(platform: string = process.platform, exists: (f: string) => boolean = existsSync): [string, string[]] | undefined {
  if (platform === 'win32') {
    const file = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
    return exists(file) ? [file, ['-NoProfile', '-NonInteractive', '-Command', WINDOWS]] : undefined
  }
  if (platform === 'darwin') return exists('/usr/bin/caffeinate') ? ['/usr/bin/caffeinate', ['-i', '/bin/sh', '-c', 'echo awake; exec cat >/dev/null']] : undefined
  const file = ['/usr/bin/systemd-inhibit', '/bin/systemd-inhibit'].find(exists)
  return file ? [file, ['--what=idle', '--who=AirLock', '--why=Your phone can answer your agents', '/bin/sh', '-c', 'echo awake; exec cat >/dev/null']] : undefined
}

/** An object, so that a test can take its place. */
export const awake = {
  /** Resolves to a function that ends it, or to undefined when this computer does not take it. */
  start(program = keeper()): Promise<(() => void) | undefined> {
    if (!program) return Promise.resolve(undefined)
    return new Promise((done) => {
      let child: ChildProcess
      try {
        child = spawn(program[0], program[1], { stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true })
      } catch {
        return done(undefined)
      }
      const stop = (): void => {
        child.stdin?.end()
        child.kill()
      }
      const late = setTimeout(() => (stop(), done(undefined)), 15_000)
      const settle = (works: boolean): void => {
        clearTimeout(late)
        done(works ? stop : undefined)
      }
      child.stdin?.on('error', () => undefined)
      child.stdout?.once('data', () => settle(true))
      child.once('error', () => settle(false)).once('exit', () => settle(false))
      // It never keeps AirLock itself running.
      child.unref()
    })
  },
}

/** Times when this computer did nothing at all, although a timer should have run. It was asleep. */
export function sleeps(every: number, least = 45_000): (now?: number) => { from: number; to: number } | undefined {
  let last = Date.now()
  return (now = Date.now()) => {
    const [from, to] = [last, now]
    last = now
    return to - from > every + least ? { from, to } : undefined
  }
}
