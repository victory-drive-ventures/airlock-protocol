// SPDX-License-Identifier: Apache-2.0
// The agents AirLock connects to. agents.json is the one list; other sites build their pages from it too.
import { connectStep, startStep } from './agent-steps.mjs'
import data from './agents.json'

export interface AgentStep {
  title: string
  code: string
  note?: string
}
export interface Agent {
  id: string
  name: string
  maker: string
  /** SVG path data on a 24x24 grid. */
  icon: string[]
  scope: string
  /** `account`: the client's maker can switch MCP off for an account, so it is not promised. */
  mcp: 'tested' | 'account'
  /** Where a real model was used to test blocking. Windows and Ubuntu when left out. */
  testedOn?: string
  ifHookFails: string
  perProject?: boolean
  connectNote?: string
  /** Why this agent has limited support. Left out for full support. */
  limited?: string
  /** What to do after connecting. */
  steps: AgentStep[]
}

export const AGENTS = data.agents as Agent[]
export const { tested: TESTED, trademarks: TRADEMARKS, testPrompt: TEST_PROMPT } = data
/** Everything from opening a terminal to starting the connected agent. */
export const startOf = (agent: Agent) => startStep(agent)
export const stepsOf = (agent: Agent): AgentStep[] => [connectStep(agent, data), ...agent.steps]
/** Start of the maintenance commands (`session reset`, `receipt verify`). */
export const NPM = data.npm
/** Finds the agents on this computer, asks once and connects them. */
export const SETUP_COMMAND = data.setup
