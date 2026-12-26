// SPDX-License-Identifier: Apache-2.0
import type { ReactNode } from 'react'

export function ViewHeading({ kicker, title, children }: { kicker: string; title: ReactNode; children: ReactNode }) {
  return (
    <div className="max-w-3xl">
      <p className="text-[15px] font-medium text-teal-300">{kicker}</p>
      <h2 className="font-display mt-2 text-4xl leading-none font-medium tracking-[-0.035em] text-white sm:text-6xl">{title}</h2>
      <p className="mt-4 text-[16px] leading-snug text-zinc-300">{children}</p>
    </div>
  )
}
