// SPDX-License-Identifier: Apache-2.0
// Puts together the texts that a program builds from pieces, such as `'.cl' + 'aude'` or `os.path.join('.claude', 'settings.json')`, so
// that they are judged like a text that stands there whole. It only works out what the program itself spells out. What a program reads or
// computes in another way stays hidden: only a sandbox can stop that.

const MOST = 200_000
const LIT = String.raw`(?:[rRbBuUfF]{0,2})(?:"((?:\\.|[^"\\\n])*)"|'((?:\\.|[^'\\\n])*)'|\x60((?:\\.|[^\x60\\$])*)\x60)`
const LITS = new RegExp(LIT, 'g')
const one = new RegExp(`^${LIT}$`)
const JOINS = /\b(?:os\.path\.join|path\.join|path\.resolve|posixpath\.join|File\.join|join|resolve)\s*\(((?:[^()"'`]|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`[^`$]*`|\((?:[^()]|\([^()]*\))*\))*)\)/g
/** `os.path.expanduser('~')`, `homedir()`, `Path.home()` and the like. */
const HOME = /\b(?:os\.path\.expanduser\s*\(\s*["']~["']\s*\)|(?:[\w.]+\.|require\(["'](?:node:)?os["']\)\.)?homedir\s*\(\s*\)|(?:pathlib\.)?Path\.home\s*\(\s*\)|Dir\.home\b|(?:os\.environ|ENV)\s*\[\s*["']HOME["']\s*\]|(?:os\.environ\.get|os\.getenv|getenv)\s*\(\s*["']HOME["']\s*\)|process\.env\.HOME\b)/g

const value = (lit: string): string | undefined => {
  const m = one.exec(lit.trim())
  return m ? (m[1] ?? m[2] ?? m[3]) : undefined
}
/** A text as it would stand in the program. */
const quote = (s: string): string => (!s.includes('"') ? `"${s}"` : !s.includes("'") ? `'${s}'` : `"${s.replace(/"/g, '\\"')}"`)
const readable = (s: string): boolean => s !== '' && /^[\t\n\r\u0020-\u007e\u00a0-\ufffc]*$/.test(s)
const decoded = (all: string, text: string, how: BufferEncoding): string => {
  const plain = Buffer.from(text, how).toString('utf8')
  return readable(plain) ? quote(plain) : all
}
const letters = (all: string, list: string): string => {
  const codes = list.split(',').filter((n) => n.trim()).map(Number)
  return codes.length && codes.every((n) => Number.isInteger(n) && n > 8 && n < 0xffff) ? quote(String.fromCharCode(...codes)) : all
}
/** The parts of a call or a list, split at the commas that stand outside of texts and brackets. */
function parts(list: string): string[] {
  const found = ['']
  let depth = 0
  for (const m of list.matchAll(/"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`[^`]*`|[\s\S]/g)) {
    if (/^[([{]$/.test(m[0])) depth++
    if (/^[)\]}]$/.test(m[0])) depth--
    if (m[0] === ',' && !depth) found.push('')
    else found[found.length - 1] += m[0]
  }
  return found.map((p) => p.trim()).filter(Boolean)
}
/** A name that is a new folder for temporary files in this program, as tests have them. */
export const isTemporary = (text: string, name: string): boolean => /^[\w$]+$/.test(name) && new RegExp(String.raw`\b${name.replace(/\$/g, '\\$')}\s*=[^\n;]*(?:mkdtemp|TemporaryDirectory|tmpdir|tempDir|gettempdir)|(?:TemporaryDirectory|mkdtemp)[^\n]*\bas\s+${name.replace(/\$/g, '\\$')}\b`).test(text)

/** The program, followed by itself with those texts put together, when there are any. */
export function pieced(text: string): string {
  if (text.length > MOST || !/["'`]\s*(?:\+|\.\s*["'`]|["'`]|\/|\[::|\.\s*(?:join|split|replace|concat|repeat|decode))|[+/]\s*[rbf]?["'`]|\bjoin\b|\bresolve\b|\bchr\s*\(|fromCharCode|fromCodePoint|b64decode|\batob\b|fromhex|unhexlify|base64|\bbytes(?:array)?\s*\(\s*\[|\\[xu]|\$\{|\bf["']/.test(text)) return text
  let now = text.replace(/\\x([0-7][0-9a-f])|\\u00([0-7][0-9a-f])|\\u\{([0-7]?[0-9a-f])\}/gi, (all, a?: string, b?: string, c?: string) => {
    const l = String.fromCharCode(parseInt((a ?? b ?? c)!, 16))
    return /[\w./~ -]/.test(l) ? l : all
  })
  now = now.replace(HOME, '"~"')
  // A name that is set once, to a text.
  const set = new Map<string, string>()
  const constants = (): void => {
    for (const m of now.matchAll(new RegExp(String.raw`(?:^|[\n;{(]|\b(?:const|let|var)\s+)\s*([A-Za-z_$][\w$]*)\s*=\s*(${LIT})\s*(?=$|[\n;,)#]|//)`, 'g'))) {
      const name = m[1]!
      if (set.has(name) || (now.match(new RegExp(String.raw`(?<![\w$.])${name.replace(/\$/g, '\\$')}\s*[+]?=(?!=)`, 'g'))?.length ?? 0) !== 1) continue
      set.set(name, m[2]!)
    }
    if (!set.size) return
    now = now.replace(new RegExp(String.raw`${LIT}|(?<![\w$.])([A-Za-z_$][\w$]*)(?![\w$]|\s*=(?!=)|\s*:)`, 'g'), (all, _a, _b, _c, name?: string) => {
      if (name !== undefined) return set.get(name) ?? all
      // `f"{d}/x"`; the one in JavaScript is below.
      return /^[rR]?[fF]/.test(all) ? all.replace(/\{(\w+)\}/g, (hole: string, n: string) => (set.has(n) ? (value(set.get(n)!) ?? hole) : hole)) : all
    })
    now = now.replace(/`(?:\\.|[^`\\])*`/g, (all) => all.replace(/\$\{\s*(?:([\w$]+)|"([^"]*)"|'([^']*)')\s*\}/g, (hole: string, n?: string, a?: string, b?: string) => a ?? b ?? (set.has(n!) ? (value(set.get(n!)!) ?? hole) : hole)))
  }
  for (let round = 0; round < 6; round++) {
    const before = now
    constants()
    now = now
      .replace(new RegExp(String.raw`\b(?:base64\.)?(?:urlsafe_)?(?:b64decode|atob|decode64)\s*\(\s*(${LIT})\s*\)`, 'g'), (all, lit: string) => decoded(all, value(lit) ?? '', 'base64'))
      .replace(new RegExp(String.raw`\bBuffer\.from\s*\(\s*(${LIT})\s*,\s*["'](base64|hex)["']\s*\)`, 'g'), (all, ...m) => decoded(all, value(m[0] as string) ?? '', m[4] as BufferEncoding))
      .replace(new RegExp(String.raw`\b(?:bytes(?:array)?\.fromhex|(?:binascii\.)?unhexlify)\s*\(\s*(${LIT})\s*\)`, 'g'), (all, lit: string) => decoded(all, value(lit) ?? '', 'hex'))
      .replace(/\b(?:chr|String\.from(?:CharCode|CodePoint))\s*\(\s*([\d\s,xXa-fA-F]+)\)|\bbytes(?:array)?\s*\(\s*\[([\d\s,]+)\]\s*\)/g, (all, a?: string, b?: string) => letters(all, a ?? b!))
      // On a text, these change only its type.
      .replace(new RegExp(String.raw`(${LIT})\s*\.(?:(?:decode|encode|toString|strip|trim)\s*\(\s*(?:["'][\w-]*["'])?\s*\))`, 'g'), '$1')
      .replace(new RegExp(String.raw`(${LIT})\s*\[\s*::\s*-1\s*\]`, 'g'), (_all, lit: string) => quote([...(value(lit) ?? '')].reverse().join('')))
      .replace(new RegExp(String.raw`(${LIT})\s*\.split\s*\(\s*["']{2}\s*\)\s*\.reverse\s*\(\s*\)\s*\.join\s*\(\s*["']{2}\s*\)`, 'g'), (_all, lit: string) => quote([...(value(lit) ?? '')].reverse().join('')))
      .replace(new RegExp(String.raw`(${LIT})\s*\.replace(?:All)?\s*\(\s*(${LIT})\s*,\s*(${LIT})\s*\)`, 'g'), (all, ...m) => {
        const [s, from, to] = [m[0], m[4], m[8]].map((l) => value(l as string) ?? '')
        return from ? quote(s!.split(from).join(to)) : all
      })
      // `''.join(map(chr, [46, 99]))` and `''.join(chr(c) for c in [46, 99])`
      .replace(/(?:""|'')\s*\.join\s*\(\s*\[?\s*(?:map\s*\(\s*chr\s*,|chr\s*\(\s*(\w+)\s*\)\s*for\s+\1\s+in)\s*[[(]([\d\s,]+)[\])]\s*\)?\s*\]?\s*\)/g, (all, _name: string, list: string) => letters(all, list))
      // `'/'.join(['a', 'b'])` and `['a', 'b'].join('/')`
      .replace(new RegExp(String.raw`(${LIT})\s*\.join\s*\(\s*[[(]([^\][()]*)[\])]\s*\)|\[([^\][]*)\]\s*\.join\s*\(\s*(${LIT})\s*\)`, 'g'), (all, ...m) => {
        const [by, list] = m[0] !== undefined ? [value(m[0] as string), m[4] as string] : [value(m[6] as string), m[5] as string]
        const all_ = parts(list).map(value)
        return by !== undefined && all_.length && !all_.includes(undefined) ? quote(all_.join(by)) : all
      })
      .replace(JOINS, (all, list: string) => {
        const [first = '', ...rest] = parts(list)
        const start = value(first), last = rest.map(value)
        if (!rest.length || last.includes(undefined) || (start === undefined && isTemporary(text, first))) return all
        return quote([start ?? '.', ...last].join('/').replace(/\/{2,}/g, '/'))
      })
      // `Path('.claude') / 'settings.json'`
      .replace(new RegExp(String.raw`(?:\b(?:pathlib\.)?Path\s*\(\s*(${LIT})\s*\)|(${LIT}))\s*/\s*(${LIT})`, 'g'), (_all, ...m) => quote(`${value((m[0] ?? m[4]) as string) ?? ''}/${value(m[8] as string) ?? ''}`))
      // Perl and PHP join with a dot.
      .replace(new RegExp(String.raw`(${LIT})(?:[ \t]*\\?\n?[ \t]*\+\s*|[ \t]*\.[ \t]*|[ \t]+)(${LIT})`, 'g'), (_all, ...m) => quote((value(m[0] as string) ?? '') + (value(m[4] as string) ?? '')))
    if (now === before) break
  }
  return now === text || !LITS.test(now) ? ((LITS.lastIndex = 0), text) : ((LITS.lastIndex = 0), `${text}\n${now}`)
}
