// SPDX-License-Identifier: Apache-2.0
type Command = [string, ...string[]]
export interface MorningPlan {
  files: [string, string | Buffer][]
  before?: Command[]
  on: Command[]
  /** A command that succeeds, or a file that exists, when the schedule is on. */
  isOn: Command | string
  off: Command[]
  after?: Command[]
}
export const COPIED: string[]
export function plan(platform: string, at: { home: string; config?: string; uid?: number; node: string; script: string; time?: string }): MorningPlan | null
export function everyMorning(choice?: string): number
