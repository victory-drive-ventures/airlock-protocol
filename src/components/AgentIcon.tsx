// SPDX-License-Identifier: Apache-2.0
import type { Agent } from '../lib/agents'

/** Decorative: the agent's name is always written next to it. Artwork: public/icon-licenses.txt. */
export function AgentIcon({ agent, size = 24 }: { agent: Agent; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="currentColor" fillRule="evenodd" clipRule="evenodd" aria-hidden className="shrink-0">
      {agent.icon.map((d) => (
        <path key={d.slice(0, 24)} d={d} />
      ))}
    </svg>
  )
}
