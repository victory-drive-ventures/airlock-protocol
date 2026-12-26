// SPDX-License-Identifier: Apache-2.0
// Turns agents.json into the steps a visitor follows. Plain JavaScript, because the other sites' builds use it too.

/** Where to run the command. */
export const startStep = (agent) => ({ title: agent.perProject ? 'Open a terminal in your project folder' : 'Open a terminal', note: 'You need Node.js 20.19 or later. There is nothing to download first.' })

/** The one command that connects the agent. */
export const connectStep = (agent, { npm }) => ({ title: 'Connect it', code: `${npm} connect ${agent.id}`, ...(agent.connectNote && { note: agent.connectNote }) })
