// SPDX-License-Identifier: Apache-2.0
// Pages of a repository on GitHub that only its owners write: its commits, tags, releases, the runs of its own pushes and the
// files on its main branch. In the project's own repository that text is as trusted as its code, so reading it does not lock a session. For
// another owner a person can say so. Everything a stranger can write there still locks: issues, pull requests, comments, and commits of a fork, which GitHub also shows under this name.
import { isAbsolute, join } from 'node:path'
import { clonedFrom, fromOutside } from './localfile'

const MAIN = '(?:main|master|HEAD)'
const PAGES = new RegExp(`^(?:|/(?:commits|releases|releases/latest|tags|branches|languages|actions/workflows|actions/runs)|/commits/${MAIN}(?:/check-runs|/status)?|/branches/${MAIN})$`)
/** Each may stand there once. `sha` and `path` are not here: they can name a commit of a fork. */
const PLAIN = /^(?:(?:per_page|page)=\d{1,4}|status=[a-z_]{1,20}|branch=(?:main|master)|event=push|head_sha=[0-9a-f]{40})$/

function isOwn(owner: string, name: string, folder: unknown): boolean {
  if (typeof folder !== 'string' || !isAbsolute(folder) || /^[\\/]{2}/.test(folder)) return false
  // In a repository that was only cloned, the owner is someone else.
  try {
    return !fromOutside(join(folder, 'x')) && clonedFrom(`https://github.com/${owner}/${name}`, folder) === undefined
  } catch {
    return false
  }
}

/** Whose page this address is, when it is written out in full and is such a page. The shell and curl may still change any other character. */
export function ownerPage(address: string): { owner: string; name: string } | undefined {
  if (!/^https:\/\/[\w./?=&-]+$/.test(address) || /\/\.{1,2}(?:[/?]|$)/.test(address)) return
  const api = /^https:\/\/api\.github\.com\/repos\/([\w-]+)\/([\w.-]+)((?:\/[\w.-]+)*)(?:\?(.*))?$/.exec(address)
  if (api) {
    const [, owner, name, page, query] = api as unknown as [string, string, string, string, string | undefined]
    const asked = query === undefined ? [] : query.split('&')
    if (!PAGES.test(page) || !asked.every((q) => PLAIN.test(q)) || new Set(asked.map((q) => q.split('=')[0])).size !== asked.length) return
    // A run for a pull request has the title that a stranger gave it.
    if (page === '/actions/runs' && !asked.includes('event=push')) return
    return { owner: owner.toLowerCase(), name }
  }
  const raw = new RegExp(`^https://raw\\.githubusercontent\\.com/([\\w-]+)/([\\w.-]+)/${MAIN}/[\\w./-]+$`).exec(address)
  return raw ? { owner: raw[1]!.toLowerCase(), name: raw[2]! } : undefined
}

/** What a session has read there: nothing from outside when it is the project's own, or else the pages of this owner. */
export function ownerSource(address: string, folder: unknown, none: string): string | undefined {
  const page = ownerPage(address)
  return page && (isOwn(page.owner, page.name, folder) ? none : `github ${page.owner}`)
}
