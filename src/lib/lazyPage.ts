// SPDX-License-Identifier: Apache-2.0
import { lazy } from 'react'

const KEY = 'airlock-reloaded-at'

/**
 * `lazy`, for pages whose code loads when they are opened. A new release replaces those files, so a tab that was
 * already open can ask for one that is gone. Reloading once gets the current release. If that didn't help, or the
 * device is offline, the error goes to PageError instead.
 */
export const lazyPage: typeof lazy = (load) =>
  lazy(() =>
    load().catch((error: unknown) => {
      if (!mayReload()) throw error
      window.location.reload()
      return new Promise<never>(() => {}) // keeps the loading placeholder up until the reload happens
    }),
  )

/** At most one automatic reload a minute, so a file that stays missing can't cause a loop. */
function mayReload(): boolean {
  if (!navigator.onLine) return false
  try {
    if (Date.now() - Number(sessionStorage.getItem(KEY)) < 60_000) return false
    sessionStorage.setItem(KEY, String(Date.now()))
    return true
  } catch {
    return false // without storage there is no way to know whether this already happened
  }
}
