// SPDX-License-Identifier: Apache-2.0
// Compiles policies/airlock.rego to the same bytes on every system. OPA writes the file's name into the module, and the
// published ones were compiled on Windows, so the name is `policies\airlock.rego` everywhere. The bytes also depend on
// OPA's version: OPA_VERSION is the one the published policies were compiled with.
import { execFileSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

export const OPA_VERSION = '1.23.2'
const NAME = 'policies\\airlock.rego'

/** Returns the bytes of policy.wasm for the repository in `root`. Needs `opa` on PATH, or OPA_BINARY, and tar. */
export function compilePolicy(root) {
  const opa = process.env.OPA_BINARY ?? 'opa'
  const found = /^Version: (\S+)/m.exec(execFileSync(opa, ['version'], { encoding: 'utf8' }))?.[1]
  if (found !== OPA_VERSION) throw new Error(`needs OPA ${OPA_VERSION}, found ${found}: another version compiles the same rules to other bytes. Set OPA_BINARY to the right one`)
  const work = mkdtempSync(join(tmpdir(), 'airlock-policy-'))
  try {
    // On Windows this name is a file in a folder. Elsewhere it is one file with a backslash in its name.
    if (process.platform === 'win32') mkdirSync(join(work, 'policies'))
    copyFileSync(join(root, 'policies/airlock.rego'), `${work}/${NAME}`)
    execFileSync(opa, ['build', '-t', 'wasm', '-e', 'airlock/authz/decision', '-o', 'bundle.tar.gz', NAME], { cwd: work, stdio: ['ignore', 'inherit', 'inherit'] })
    mkdirSync(join(work, 'out'))
    // tar warns on Linux that it removes the leading `/` from the names, which is what is wanted here.
    execFileSync('tar', ['-xzf', '../bundle.tar.gz'], { cwd: join(work, 'out'), stdio: 'ignore' })
    return readFileSync(join(work, 'out/policy.wasm'))
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}
