// SPDX-License-Identifier: Apache-2.0
// Turns agents.json into the steps a visitor follows. Plain JavaScript, because the other sites' builds use it too.
// `published` in agents.json says whether the npm package is live: only then do the sites show the npx command.

/** Where to run the command. `request` means the visitor may first have to ask for the folder. */
export function startStep(agent, { published }) {
  if (published) return { title: agent.perProject ? 'Open a terminal in your project folder' : 'Open a terminal', note: 'You need Node.js 20.19 or later.', request: false }
  return { title: 'Open a terminal in your AirLock folder', note: 'No folder yet? AirLock isn’t on npm yet, so ask us for a copy. It needs Node.js 20.19 or later.', request: true }
}

/** The one command that connects the agent. */
export function connectStep(agent, { published, npm }) {
  const code = published ? `${npm} connect ${agent.id}` : `node connect.mjs ${agent.id}${agent.perProject ? ' --project "C:\\path\\to\\your-project"' : ''}`
  const notes = [!published && agent.perProject && 'Change the path to your project folder.', agent.connectNote].filter(Boolean)
  return { title: 'Connect it', code, ...(notes.length && { note: notes.join(' ') }) }
}

/** Start of the maintenance commands (`session reset`, `receipt verify`). */
export const maintain = ({ published, npm }) => (published ? npm : 'node ./claude/scripts/airlock.mjs')
