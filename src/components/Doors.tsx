// SPDX-License-Identifier: Apache-2.0
/** AirLock's mark, as the phone app draws it. The doors open for a yes and close for a no. */
export function Doors({ answer, className }: { answer?: 'yes' | 'no'; className: string }) {
  const by = answer === 'yes' ? 20 : answer === 'no' ? -11 : 0
  const door = 'transition-transform duration-500 ease-out motion-reduce:transition-none'
  return (
    <svg viewBox="0 0 120 120" className={className} aria-hidden>
      <circle cx="60" cy="60" r="46" fill="#0b1512" stroke="#fbfbf6" strokeWidth="2.5" />
      {by !== 0 && <circle cx="60" cy="60" r="54" fill="none" stroke={by > 0 ? '#21fbac' : '#ff8a75'} strokeWidth="1.5" opacity="0.6" />}
      <rect x="43" y="33" width="6" height="54" rx="3" fill="#ff8a75" className={door} style={{ transform: `translateX(${-by}px)` }} />
      <rect x="71" y="33" width="6" height="54" rx="3" fill="#21fbac" className={door} style={{ transform: `translateX(${by}px)` }} />
    </svg>
  )
}
