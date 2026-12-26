// SPDX-License-Identifier: Apache-2.0
import { writeSync } from 'node:fs'

/** Synchronous writes: process.stdout/stderr can drop buffered data on process.exit() with a Windows pipe. */
function put(fd: 1 | 2, text: string): void {
  let bytes = Buffer.from(text, 'utf8')
  for (let tries = 0; bytes.length > 0 && tries < 1000; tries++) {
    try {
      bytes = bytes.subarray(writeSync(fd, bytes))
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EAGAIN') return // reader is gone: the exit code still stands
    }
  }
}
export const out = (text: string): void => put(1, text)
export const err = (text: string): void => put(2, text)

/** Control characters never reach a terminal or a client log from tool-supplied text. */
// oxlint-disable-next-line no-control-regex
export const oneLine = (text: string): string => text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').slice(0, 600)

export class GateError extends Error {
  readonly rule: string
  constructor(rule: string, message: string) {
    super(message)
    this.rule = `airlock.gate.${rule}`
  }
}

export const MAX_INPUT_BYTES = 16 * 1024 * 1024

export async function readStdin(): Promise<string> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of process.stdin) {
    size += (chunk as Buffer).length
    if (size > MAX_INPUT_BYTES) throw new GateError('input_too_large', `stdin exceeds ${MAX_INPUT_BYTES} bytes`)
    chunks.push(chunk as Buffer)
  }
  try {
    // `ignoreBOM: false` drops the BOM Windows PowerShell may prepend.
    return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks))
  } catch {
    throw new GateError('malformed_json', 'stdin is not valid UTF-8')
  }
}

/** Reads `--name value`; a flag without a value is a usage error, never ignored. */
export function option(args: readonly string[], name: string): string | undefined {
  const at = args.indexOf(name)
  if (at === -1) return undefined
  const value = args[at + 1]
  if (value === undefined || value.startsWith('--')) throw new GateError('usage', `${name} needs a value`)
  return value
}

export function rejectUnknown(args: readonly string[], withValue: readonly string[], bare: readonly string[]): void {
  for (let i = 0; i < args.length; i++) {
    if (withValue.includes(args[i]!)) i++
    else if (!bare.includes(args[i]!)) throw new GateError('usage', `unknown argument ${oneLine(args[i]!)}`)
  }
}
