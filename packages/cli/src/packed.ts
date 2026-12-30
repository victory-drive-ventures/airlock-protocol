// SPDX-License-Identifier: Apache-2.0
// Commands that unpack a text and run it at once, such as `echo cm0gLXJm | base64 -d | sh`. Where the command holds the text itself, it is
// unpacked here and judged like any other command. Where it does not, nobody can tell before what it does, so a person has to look.

const DECODER = String.raw`(?:base64\s+(?:-d|-D|-di|--decode)|openssl\s+(?:base64|enc)\b[^|;&)\n]*\s-d\b[^|;&)\n]*|xxd\s+-(?:r\s+-p|p\s+-r|rp|pr|r)|gunzip(?:\s+-c)?|gzip\s+-\w*d\w*|zcat|rev)`
const RUNS = String.raw`(?:(?:ba|z|da|k)?sh|pwsh|powershell|python\d?(?:\.\d+)?|node|perl|ruby|php)`
/** Straight into a program that runs what it is given. One that is given a file too only reads the text. */
const PIPED = new RegExp(String.raw`${DECODER}[^|;&\n]*\|\s*(?:(?:\w+do|env|exec|nohup)\s+)*(?:[^\s|;&]*\/)?(${RUNS})(?:\s+-[\w-]*)*\s*(?:$|[;&|)\n])`, 'g')
/** `eval "$(...)"`, `sh -c "$(...)"`, `source <(...)`, and `$(...)` where a command stands. */
const FILLED = new RegExp(String.raw`(?:\beval|\b(${RUNS})\s+-\w*[ce]|\bsource|(?:^|[\s;&|])\.|(?:^|[;&|\n]))\s*["']?(?:\$\(|\x60|<\()[^)\x60\n]*${DECODER}`, 'g')
/** The packed text itself: before the program that unpacks it, or after `<<<`. */
const PACKED = new RegExp(String.raw`\b(?:echo|printf)\s+(?:-\w+\s+)*["']?([\w+/=-]{4,})["']?\s*\|\s*(${DECODER})|(${DECODER})\s*<<<\s*["']?([\w+/=-]{4,})`, 'g')
/** PowerShell has an option of its own for this. */
const ENCODED = /\b(?:pwsh|powershell)(?:\.exe)?\b[^|;&\n]*?\s-e(?:c|nc\w*)?\s+["']?([\w+/=]{8,})/gi

function unpack(text: string, how: string): string | undefined {
  if (!/^(?:base64|xxd)/.test(how)) return
  const plain = Buffer.from(text, how.startsWith('xxd') ? 'hex' : 'base64').toString('utf8')
  // Only what is all text can be judged.
  return plain && /^[\t\n\r\u0020-\u007e\u00a0-\ufffc]*$/.test(plain) ? plain : undefined
}

/** The name of a command that runs what nobody can read before. `destructive` holds it for a person. */
export const SEALED = 'airlock-sealed-text'
/** What a command unpacks and runs, and the program that runs it. */
export function packed(source: string): { runs: string; text: string }[] {
  if (!/base64|openssl|xxd|g(?:un)?zip|zcat|\brev\b|\s-e(?:c|nc\w*)?\s/i.test(source)) return []
  const found = [...source.matchAll(ENCODED)].map((m) => ({ runs: 'powershell', text: Buffer.from(m[1]!, 'base64').toString('utf16le') }))
  // Text in quotes is only text, unless the shell fills something into it, or it is the packed text.
  const text = source.replace(/'([^']*)'|"((?:\\[\s\S]|[^"\\])*)"/g, (all, one?: string, two?: string) => (/^[\w+/=-]*$/.test(one ?? two ?? '') || /\$\(|`/.test(two ?? '') ? all : 'text'))
  const runs = [...text.matchAll(PIPED), ...text.matchAll(FILLED)].map((m) => m[1] ?? 'sh')
  if (!runs.length) return found
  const texts = [...text.matchAll(PACKED)].map((m) => unpack(m[1] ?? m[4]!, m[2] ?? m[3]!))
  // Every one has to say its text, or else one stays sealed.
  if (texts.length < runs.length || texts.includes(undefined)) return [...found, { runs: SEALED, text: '' }]
  return [...found, ...texts.map((t, i) => ({ runs: runs[i] ?? runs[0]!, text: t! }))]
}
