// SPDX-License-Identifier: Apache-2.0
import { Component, type ReactNode } from 'react'

/** Shown in place of a page that failed to load, so the rest of the site keeps working. */
export class PageError extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  render() {
    if (!this.state.failed) return this.props.children
    return (
      <div role="alert" className="flex flex-col items-start gap-4 rounded-[10px] bg-white p-6 text-black sm:p-8">
        <h2 className="text-[26px] leading-tight font-medium tracking-[-0.02em]">This page didn&rsquo;t load</h2>
        <p className="text-[16px]">Check your connection, then refresh. If the site was just updated, wait a minute first.</p>
        <button type="button" onClick={() => window.location.reload()} className="rounded-[10px] bg-forest px-5 py-3 text-[15px] font-medium text-white hover:bg-black">Refresh the page</button>
      </div>
    )
  }
}
