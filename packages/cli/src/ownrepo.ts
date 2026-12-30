// SPDX-License-Identifier: Apache-2.0
// Pages of a repository on GitHub that only its owners write: its commits, tags, releases, the runs of its own pushes and the
// files on its main branch. In the project's own repository that text is as trusted as its code, so reading it does not lock a session. For
// another owner a person can say so. Everything a stranger can write there still locks: issues, pull requests, comments, and commits of a fork, which GitHub also shows under this name.
import { readFileSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import { gitAt } from './git'
import { clonedFrom, fromOutside } from './localfile'
import { owners, projectOf } from './sites'

const MAIN = '(?:main|master|HEAD)'
const PAGES = new RegExp(`^(?:|/(?:commits|releases|releases/latest|tags|branches|languages|actions/workflows|actions/runs|private-vulnerability-reporting)|/contents(?:/[\\w.-]+)*/?|/commits/${MAIN}(?:/check-runs|/status)?|/branches/${MAIN})$`)
/** What was checked, or stands in, one commit. A commit of a fork has such pages under this name too, so Git has to know it. */
const COMMIT = /^\/commits\/([0-9a-f]{7,40})(?:\/check-runs|\/status)?$/
/** The same pages on the website. Not the list of runs or branches: those show the titles of pull requests. */
const WEB = new RegExp(`^(?:|/|/releases|/releases/latest|/releases/tag/[\\w.@-]+|/tags|/commits/${MAIN}|/(?:upload|new)/${MAIN}(?:/[\\w.-]+)*|/(?:blob|tree)/${MAIN}(?:/[\\w.-]+)*)/?$`)
/** Each may stand there once. `sha` and `path` are not here: they can name a commit of a fork. */
const PLAIN = /^(?:(?:per_page|page)=\d{1,4}|status=[a-z_]{1,20}|branch=(?:main|master)|event=push|ref=(?:main|master)|head_sha=[0-9a-f]{40})$/

/** Whether the project in this folder belongs to this owner on GitHub. */
export const ownsHere = (owner: string, folder: unknown): boolean => isOwn(owner, 'x', folder)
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
export function ownerPage(address: string): { owner: string; name: string; commit?: string } | undefined {
  if (!/^https:\/\/[\w./?=&-]+$/.test(address) || /\/\.{1,2}(?:[/?]|$)/.test(address)) return
  // The owner's own page, and the list of what they have.
  const about = /^https:\/\/api\.github\.com\/(?:orgs|users)\/([\w-]+)(?:\/repos)?(?:\?(?:per_page|page)=\d{1,4})?$/.exec(address)
  if (about) return { owner: about[1]!.toLowerCase(), name: about[1]! }
  const api = /^https:\/\/api\.github\.com\/repos\/([\w-]+)\/([\w.-]+)((?:\/[\w.-]+)*)\/?(?:\?(.*))?$/.exec(address)
  if (api) {
    const [, owner, name, page, query] = api as unknown as [string, string, string, string, string | undefined]
    const asked = query === undefined ? [] : query.split('&')
    const commit = COMMIT.exec(page)?.[1]
    if (!(commit || PAGES.test(page)) || !asked.every((q) => PLAIN.test(q)) || new Set(asked.map((q) => q.split('=')[0])).size !== asked.length) return
    // A run for a pull request has the title that a stranger gave it.
    if (page === '/actions/runs' && !asked.includes('event=push')) return
    return { owner: owner.toLowerCase(), name, ...(commit && { commit }) }
  }
  const web = webPage(address)
  if (web) return web
  const raw = new RegExp(`^https://raw\\.githubusercontent\\.com/([\\w-]+)/([\\w.-]+)/(?:${MAIN}|([0-9a-f]{40}))/[\\w./-]+$`).exec(address)
  return raw ? { owner: raw[1]!.toLowerCase(), name: raw[2]!, ...(raw[3] && { commit: raw[3] }) } : undefined
}

/** The same for a page on github.com itself, which a browser can show. */
export function webPage(address: string): { owner: string; name: string } | undefined {
  if (/\/\.{1,2}(?:[/?]|$)/.test(address)) return
  const form = /^https:\/\/github\.com\/organizations\/([\w-]+)\/repositories\/new$/.exec(address)
  if (form) return { owner: form[1]!.toLowerCase(), name: form[1]! }
  const [, owner, name, page] = /^https:\/\/github\.com\/([\w-]+)\/([\w.-]+)((?:\/[\w.@-]*)*)$/.exec(address) ?? []
  // These are pages of GitHub itself, and not owners.
  if (!owner || !name || !WEB.test(page!) || /^(?:orgs|users|search|topics|settings|notifications|marketplace|sponsors|features|apps|collections|trending|explore|issues|pulls|discussions|stars|login|about|gist|enterprise|codespaces|new|account|organizations|security|advisories)$/i.test(owner)) return
  return { owner: owner.toLowerCase(), name }
}

/** Whether this commit is on the main branch of the project in this folder, as Git last saw it at the place it is published. */
function onMain(commit: string, folder: unknown): boolean {
  if (typeof folder !== 'string' || !isAbsolute(folder) || /^[\\/]{2}/.test(folder)) return false
  return ['main', 'master'].some((b) => {
    try {
      gitAt(folder, ['merge-base', '--is-ancestor', `${commit}^{commit}`, `refs/remotes/origin/${b}`], 1500)
      return true
    } catch {
      return false
    }
  })
}

/** The number of downloads and the versions behind each tag of a package on npm: no room there for a sentence. */
const NPM_NUMBERS = /^https:\/\/(?:api\.npmjs\.org\/downloads\/(?:point|range)\/[\w:.-]+|registry\.npmjs\.org\/-\/package)\/(?:@[\w.-]+(?:\/|%2[fF]))?[\w.-]+(?:\/dist-tags)?$/
const npmNumbers = (address: string): boolean => NPM_NUMBERS.test(address) && !/\/\.{1,2}(?:\/|$)/.test(address) && (address.startsWith('https://api.') || address.endsWith('/dist-tags'))

/**
 * The same for `gh`: releases, what the repository says about itself, its workflows, and the runs of its own pushes. Other runs show the
 * title of a pull request. Without a name, `gh` takes the repository of the folder, so that has to have one owner and the command may not leave it.
 */
export function ghSource(rest: readonly string[], command: string, folder: unknown, none: string): string | undefined {
  const [what, verb, ...more] = rest
  const kind = `${what} ${verb}`
  if (!/^(?:release (?:list|view)|repo view|workflow list|run list)$/.test(kind) || rest.some((w) => /[$`]|^--(?:web|repo=|event=)|^-[Re]./.test(w))) return
  const after = (...names: string[]): string[] => more.flatMap((w, i) => (names.includes(w) ? [more[i + 1] ?? ''] : []))
  const [events, repos] = [after('--event', '-e'), after('--repo', '-R')]
  if (kind === 'run list' && !(events.length === 1 && events[0] === 'push')) return
  const named = kind === 'repo view' && more[0] !== undefined && !more[0].startsWith('-') ? [more[0]] : repos
  if (named.length > 1) return
  if (named.length === 1) {
    const [, owner, name] = /^([\w-]+)\/([\w.-]+)$/.exec(named[0]!) ?? []
    return owner && name ? (isOwn(owner, name, folder) ? none : `github ${owner.toLowerCase()}`) : undefined
  }
  if (/\b(?:cd|pushd|popd|chdir|GIT_\w+|GH_\w+)\b|Set-Location/i.test(command)) return
  try {
    const repo = projectOf(folder)
    // `gh repo set-default` can name another repository.
    if (repo === undefined || /gh-resolved\s*=\s*(?!base\s*$)/m.test(readFileSync(join(repo, 'config'), 'utf8'))) return
    const all = [...(owners(repo) ?? [])]
    const owner = all.length === 1 ? /^github\.com\/([\w-]+)$/.exec(all[0]!)?.[1] : undefined
    return owner && isOwn(owner, 'x', folder) ? none : undefined
  } catch {
    return
  }
}

/** What a session has read there: nothing from outside when it is the project's own, or else the pages of this owner. */
export function ownerSource(address: string, folder: unknown, none: string): string | undefined {
  if (npmNumbers(address)) return none
  const page = ownerPage(address)
  if (page?.commit && !(isOwn(page.owner, page.name, folder) && onMain(page.commit, folder))) return
  return page && (isOwn(page.owner, page.name, folder) ? none : `github ${page.owner}`)
}
