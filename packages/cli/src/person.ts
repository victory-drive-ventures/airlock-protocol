// SPDX-License-Identifier: Apache-2.0
// Whether a person's own terminal runs this, as far as AirLock can tell. A program can open a terminal of its own, but what an agent
// starts inherits the marks that the agent leaves in the environment. A program can take its own marks away; on Linux those of the
// programs above it can still be read. This makes it harder and proves nothing: only a passkey does.
import { readFileSync } from 'node:fs'

const MARKS = ['CLAUDECODE', 'CODEX_SANDBOX', 'CODEX_SANDBOX_NETWORK_DISABLED', 'CODEX_THREAD_ID', 'GEMINI_CLI', 'CURSOR_AGENT', 'COPILOT_CLI']
const MOST_PARENTS = 40

/** The mark of an agent that started this program, or one above it. */
export function agentAround(): string | undefined {
  const own = MARKS.find((m) => process.env[m])
  if (own || process.platform !== 'linux') return own
  try {
    for (let pid = process.ppid, i = 0; pid > 1 && i < MOST_PARENTS; i++) {
      const text = readFileSync(`/proc/${pid}/environ`, 'utf8').split('\0')
      const found = MARKS.find((m) => text.some((v) => v.startsWith(`${m}=`) && v.length > m.length + 1))
      if (found) return found
      // The name of the program stands in brackets, and can hold brackets and spaces itself.
      pid = Number(readFileSync(`/proc/${pid}/stat`, 'utf8').replace(/^.*\)/s, '').trim().split(' ')[1])
    }
  } catch {
    /* The program of another person, or one that is gone. */
  }
  return
}
/** An object, so that a test can take its place: the tests themselves often run in an agent. */
export const around = { agent: agentAround }

/** Whether there is a terminal to ask in. Refuses one that an agent opened. */
export function terminal(): boolean {
  if (!process.stdin.isTTY || !process.stdout.isTTY) return false
  const mark = around.agent()
  if (mark) throw new Error(`an agent started this terminal (${mark} is set), and a person has to run this. Open a new terminal window yourself and run it there`)
  return true
}
