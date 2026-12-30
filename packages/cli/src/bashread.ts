// SPDX-License-Identifier: Apache-2.0
// Reads more of the shell's language than `plainLines`, for the one tool that is certain to be Bash or zsh: Claude Code's own `Bash`. Other
// agents give the same name to a tool that may be PowerShell. The rule stays: what is not understood completely is not read-only. So there
// is no `$(...)`, no here-document, no file to write to, and a variable counts only when this same command set it, or when it is `$HOME`. A
// loop is read as what it runs: its commands, once for each word in its list.
import { homedir } from 'node:os'

export interface Word {
  readonly text: string
  /** The shell puts file names here. They all begin with the text before the first special character, which is never `-` alone. */
  readonly glob: boolean
  readonly quoted: boolean
}
export interface Line {
  readonly words: readonly Word[]
  /** What stands before it: nothing, `;` (or a new line), `&&`, `||` or `|`. */
  readonly after: string
  /** What stands behind it. */
  readonly before: string
}

const LONGEST = 4000
const home = (): string => {
  const at = process.env.HOME || homedir()
  return process.platform === 'win32' ? at.replaceAll('\\', '/') : at
}
const DOUBLE = /[\\$`"!]/
const GLOB = /[*?[\]^{}]/
/** Each part has something in it, and no slash, so that no address of another computer can appear. */
const BRACES = /\{\w[\w.-]*(?:,\w[\w.-]*)+\}/g

/** A loop over plain words. It ends at the first `done` before which everything is understood, so that no quote or comment can hide it. */
const LOOP = /^for ([A-Za-z]) in ((?:[\w./:@%+,][\w./:@%+,=-]* +)*[\w./:@%+,][\w./:@%+,=-]*) *[;\n]\s*do[ \n]/
const DONE = /[;\n]\s*done(?: 2>\/dev\/null| 2>&1)?(?= *(?:[;|\n]|&&|$))/g
const MOST = { words: 40, lines: 300, ends: 20 }

function loop(rest: string, vars: Map<string, string>): { lines: Line[]; length: number } | undefined {
  const m = LOOP.exec(rest)
  const name = m?.[1] ?? ''
  const values = m?.[2]!.split(/ +/) ?? []
  if (!m || values.length > MOST.words || process.env[name] !== undefined) return
  const inside = rest.slice(m[0].length)
  for (const end of [...inside.matchAll(DONE)].slice(0, MOST.ends)) {
    const body = inside.slice(0, end.index)
    if (/(?:^|[\s;|&])#/.test(body)) return
    const length = m[0].length + end.index + end[0].length
    // With a pipe behind it, a loop may run in a shell of its own. Nobody knows then what its variables and folders are afterwards.
    const piped = /^ *\|/.test(rest.slice(length))
    const held = new Map(vars)
    const lines: Line[] = []
    const understood = values.every((value) => {
      const once = bashLines(body, held.set(name, value))
      return once !== undefined && lines.push(...once.map((l, i) => (i ? l : { ...l, after: ';' }))) <= MOST.lines
    })
    if (!understood) continue
    const sets = [...held].some(([k, v]) => k !== name && vars.get(k) !== v)
    if (piped && (sets || lines.some((l) => l.words[0]!.text === 'cd'))) return
    for (const [k, v] of held) vars.set(k, v)
    vars.delete(name)
    return { lines, length }
  }
  return
}

/** The simple commands of the text with their words as the shell passes them on, or undefined when any of it is not understood. */
export function bashLines(text: string, vars = new Map<string, string>()): Line[] | undefined {
  if (text.length > LONGEST || !/^[ -~\n]*$/.test(text)) return
  const lines: { words: Word[]; after: string; before: string }[] = []
  // `vars` has only names of one letter: longer ones, such as PATH or zsh's own `path`, can change which program runs.
  let words: Word[] = []
  let after = ''
  // Whether this command surely runs, in the shell itself. Only then is it certain what a variable holds afterwards.
  let sure = true
  let i = 0
  const value = (at: number, quoted: boolean): [string, number] | undefined => {
    const m = /^\$(?:(HOME|[A-Za-z])(?!\w)|\{(HOME|[A-Za-z])\})/.exec(text.slice(at, at + 8))
    const name = m?.[1] ?? m?.[2] ?? ''
    const held = name === 'HOME' ? home() : vars.get(name)
    // In zsh, `$x:h` and `$x[1]` take a part of the value.
    if (!m || held === undefined || /^[:[]/.test(text.slice(at + m[0].length)) || (!quoted && !/^[\w./:@%+,=-]*$/.test(held))) return
    return [held, at + m[0].length]
  }
  const end = (by: string): boolean => {
    if (!words.length) {
      // A new line after an operator, or an empty line.
      if (by === '\n' || (by === '' && (after === ';' || after === ''))) return true
      return false
    }
    const set = words.length === 1 && !words[0]!.quoted ? /^([A-Za-z])=$/.exec(words[0]!.text) : null
    if (set) return false
    lines.push({ words, after, before: by === '\n' ? ';' : by })
    if (by === '\n' || by === ';') sure = true
    else if (by !== '&&') sure = false
    else sure = sure && words[0]!.text === 'cd'
    ;[words, after] = [[], by === '\n' ? ';' : by]
    return true
  }
  while (i < text.length) {
    const rest = text.slice(i)
    let m: RegExpExecArray | null
    let by: string
    // Only where it surely runs, so that it is certain what its variables hold afterwards.
    const looped: ReturnType<typeof loop> = !words.length && sure && (after === '' || after === ';') && rest.startsWith('for ') ? loop(rest, vars) : undefined
    if (looped) {
      by = /^ *(?:&&|\|\||[;|\n]|$)/.exec(rest.slice(looped.length))![0]
      const before: string = by.trimStart() === '' && by.includes('\n') ? ';' : by.trim()
      const last = looped.lines.length - 1
      lines.push(...looped.lines.map((l: Line, n: number) => ({ ...l, words: [...l.words], after: n ? l.after : after, before: n === last ? before : l.before || ';' })))
      after = before
      sure = before === ';' || before === ''
      i += looped.length + by.length
    } else if ((m = /^(?: |\\\n)+/.exec(rest))) i += m[0].length
    else if ((m = /^(?:&&|\|\||[;|\n])/.exec(rest))) {
      if (!end(m[0])) return
      i += m[0].length
    } else if ((m = /^#[\w ,.:=-]*(?=\n|$)/.exec(rest))) i += m[0].length
    // A shell skips the rest of this line, so a quote in it would hide what the next lines do.
    else if (rest[0] === '#') return
    else if (words.length && (m = /^(?:[12]?>&[12]|[12&]?>{1,2} ?\/dev\/null)(?=[ ;|\n]|$)/.exec(rest))) i += m[0].length
    else {
      const set = words.length ? null : /^([A-Za-z])=/.exec(rest)
      if (set) i += set[0].length
      let [out, glob, quoted, before] = ['', false, false, '']
      const from = i
      while (i < text.length && !/[ ;|\n]/.test(text[i]!)) {
        const c = text[i]!
        if (c === "'") {
          const close = text.indexOf("'", i + 1)
          if (close === -1) return
          out += text.slice(i + 1, close)
          ;[i, quoted] = [close + 1, true]
        } else if (c === '"') {
          for (i++; text[i] !== '"'; ) {
            if (i >= text.length) return
            const d = text[i]!
            if (!DOUBLE.test(d)) out += text[i++]
            else if (d === '\\') {
              const next = text[i + 1]
              if (next === undefined || next === '\n' || next === '!') return
              out += /[$`"\\]/.test(next) ? next : d + next
              i += 2
            } else if (d === '$' && /^["|) ]/.test(text.slice(i + 1))) out += text[i++]
            else {
              const v = d === '$' ? value(i, true) : undefined
              if (!v) return
              out += v[0]
              i = v[1]
            }
          }
          ;[i, quoted] = [i + 1, true]
        } else if (c === '\\') {
          const next = text[i + 1]
          if (next === undefined || !/[^\w\s]/.test(next)) return
          out += next
          ;[i, quoted] = [i + 2, true]
        } else if (c === '$') {
          const v = value(i, false)
          if (!v) return
          out += v[0]
          ;[i, quoted] = [v[1], true]
        } else if (c === '~' && i === from) {
          if (!/^~(?=[/ ;|\n]|$)/.test(text.slice(i))) return
          out += home()
          ;[i, quoted] = [i + 1, true]
        } else if (c === '~' && (!out || /[:=]/.test(text[i - 1]!))) return
        else if (GLOB.test(c)) {
          if (!glob) before = out
          ;[out, glob] = [out + c, true]
          i++
        // Not `#`: with zsh's `extendedglob`, `a#-o` also stands for a file named `-o`.
        } else if (/[\w./:@%+,=~-]/.test(c) || (c === '!' && /^!(?= )/.test(text.slice(i)) && i === from && words.length)) {
          out += c
          i++
        } else return
      }
      if (set) {
        if (glob || !sure || !/^[ -~]*$/.test(out) || process.env[set[1]!] !== undefined || !/^ *(?:[;\n]|&&|$)/.test(text.slice(i))) return
        vars.set(set[1]!, out)
        // It is no command, and cannot fail, so what follows runs as surely as it did.
        const by = /^ *(?:[;\n]|&&)/.exec(text.slice(i))?.[0]
        i += by?.length ?? 0
        if (by === undefined && !lines.length) return
        continue
      }
      // zsh replaces `=name` by where that program is.
      if (/^=/.test(text[from] ?? '') && !/^=+$/.test(out)) return
      if (glob) {
        const flat = out.replace(BRACES, '')
        // Names of files must not turn into options, or into the address of another computer.
        if (/[{}]/.test(flat) || !(/^[\w.~/:]/.test(before) || (/^--(?:include|exclude|exclude-dir)=/.test(before) && !quoted))) return
      }
      words.push({ text: out, glob, quoted })
    }
  }
  return end('') && lines.length ? lines : undefined
}

const D = (delimiter: string): string => {
  const d = `\\${delimiter}`
  return `(?:\\\\[^\\n]|\\[\\^?(?:\\[:\\w+:\\]|[^\\[\\]\\\\\\n${d}])+\\]|[^\\\\\\[\\n${d}])*`
}
const AT = `(?:\\d+|\\$|/${D('/')}/)`
const REPLACE = ['/', '|', '#', ',', '@'].map((d) => `s\\${d}${D(d)}\\${d}(?:\\\\[^\\n]|[^\\\\\\n\\${d}])*\\${d}[gIp\\d]*`).join('|')
/** Prints, deletes and replaces text on its way to the screen. `w` writes a file and `e` starts a program, so nothing else passes. */
const SED = new RegExp(`^(?: *(?:(?:${AT}(?:, *(?:\\+?\\d+|\\$|/${D('/')}/))?)? *(?:[pdq=]|${REPLACE})) *(?:;|$))+$`)

function sed(words: readonly Word[]): boolean {
  let script = false
  for (let i = 0; i < words.length; i++) {
    const { text, glob } = words[i]!
    const bare = /^-(?:[nEr]+)$/.test(text)
    if (bare) continue
    const given = /^-[nEr]*e$/.test(text) ? words[++i] : undefined
    if (given === undefined && text.startsWith('-')) return false
    if (given === undefined && script) continue
    const code = given ?? { text, glob }
    if (code.glob || !SED.test(code.text)) return false
    script = true
  }
  return script
}

/** Prints columns. Everything else that awk can do, such as starting a program or writing a file, needs more than this. */
const AWK = /^ *\{ *print(?: +\$(?:\d{1,3}|NF)(?: *,? *\$(?:\d{1,3}|NF))*)? *\} *$/
function awk(words: readonly Word[]): boolean {
  const rest = words[0]?.text === '-F' ? words.slice(2) : /^-F[^\n]+$/.test(words[0]?.text ?? '') ? words.slice(1) : words
  // GNU awk reads `/inet/...` as a connection, and `a=b` as a variable to set.
  return AWK.test(rest[0]?.text ?? '') && !rest[0]!.glob && rest.slice(1).every((w) => !/^-|=|\/inet/.test(w.text))
}

const FIND = /^-(?:i?name|i?path|i?regex|type|maxdepth|mindepth|newer(?:mt)?|[mac]time|[mac]min|size|empty|not|o|or|a|and|prune|print|print0|printf|L|H|P|\d+\w?)$/
const all = (flags: RegExp) => (words: readonly Word[]): boolean => words.every((w) => !w.text.startsWith('-') || flags.test(w.text))

/** Programs that cannot write a file, start another program or open a connection, whatever else these options make them do. */
const READERS: Readonly<Record<string, (words: readonly Word[]) => boolean>> = {
  pwd: (w) => !w.length,
  true: () => true,
  echo: () => true,
  // zsh works out a number in brackets, and that can hold a command.
  printf: (w) => w.every((x) => !x.text.startsWith('-') && !/[[`$]/.test(x.text)),
  ls: all(/^(?:-[A-Za-z1]+|--(?:color(?:=\w+)?|time-style=[\w+%:. -]+|full-time|human-readable|all|almost-all|recursive|reverse|sort=\w+))$/),
  cat: all(/^-[nbAeEtTsv]+$/),
  head: all(/^-(?:\d+|[nc]\d*|q|v)$/),
  tail: all(/^-(?:\d+|[nc]\d*|q|v)$/),
  wc: all(/^-[lwcmL]+$/),
  // The one that Claude Code brings can start a program, with `--filter` and `--pager`.
  grep: all(/^(?:-[A-PR-Za-z]+\d*|-\d+|--(?:include|exclude|exclude-dir|color|colour|context|max-count)=[^\n]*|--(?:color|line-number|ignore-case|no-messages|no-filename|with-filename|count|recursive|word-regexp|fixed-strings|extended-regexp|only-matching|invert-match|files-with-matches|text|quiet))$/),
  rg: all(/^(?:-[nilcwoFNHhuUsSvP]+|-[gtTABCme]\d*|--(?:files|hidden|no-ignore|no-heading|line-number|count|files-with-matches|ignore-case|fixed-strings|multiline|json|stats)|--(?:glob|type|max-count|context)=[^\n]*)$/),
  sed,
  awk,
  cut: all(/^-(?:[dfcb][^\n]*|s)$/),
  tr: all(/^-[cdsC]+$/),
  // The name of a file for the result comes second in `uniq`.
  uniq: (w) => w.every((x) => /^-[cdui]+$/.test(x.text)),
  sort: all(/^-(?:[nrufbhVRgMisdzc]+|k[\d.,nrfbhVg]*|t[^\n]?)$/),
  nl: all(/^-(?:ba|b|w\d*|s)$/),
  tac: (w) => w.every((x) => !x.text.startsWith('-')),
  rev: (w) => w.every((x) => !x.text.startsWith('-')),
  column: all(/^-(?:t|s[^\n]?)$/),
  seq: (w) => w.every((x) => /^\d+$/.test(x.text)),
  sleep: (w) => w.length === 1 && /^\d{1,3}(?:\.\d+)?s?$/.test(w[0]!.text),
  basename: all(/^-[as]$/),
  dirname: (w) => w.every((x) => !x.text.startsWith('-')),
  realpath: all(/^-[em]$/),
  stat: all(/^(?:-[cfLt]|--(?:format|printf)=[^\n]*)$/),
  du: all(/^(?:-[abchkmsx]+|-d\d*|--(?:exclude|max-depth)=[^\n]*)$/),
  df: all(/^-[hkmTi]+$/),
  diff: all(/^(?:-[rqubwBiNaEys]+|-U\d*|--(?:brief|strip-trailing-cr|unified(?:=\d+)?|exclude=[^\n]*|color(?:=\w+)?))$/),
  cmp: all(/^-[sbl]$/),
  comm: all(/^-[123]+$/),
  md5sum: all(/^-[bct]$/),
  sha1sum: all(/^-[bct]$/),
  sha256sum: all(/^-[bct]$/),
  which: all(/^-a$/),
  jq: all(/^(?:-[rcsnejSMaC]+|--(?:arg|argjson|tab|slurp|raw-output|compact-output))$/),
  find: (w) => w.every((x) => (x.text.startsWith('-') ? FIND.test(x.text) : true)),
  // Without the plus sign it sets the clock.
  date: (w) => w.every((x, i) => /^(?:-u|-I\w*|-[dr]|\+[^\n]*)$/.test(x.text) || /^-[dr]$/.test(w[i - 1]?.text ?? '')),
}

/** Text that these are given is not a place to read from, or only a pattern, so an address in it leads nowhere. */
const TEXT_ONLY = new Set(['echo', 'printf', 'true'])
const PATTERNS = new Set(['grep', 'rg', 'sed'])

export const reads = (name: string, words: readonly Word[]): boolean => Object.hasOwn(READERS, name) && READERS[name]!(words)
/** Opening a path on another computer is a network request. */
export const elsewhere = (name: string, words: readonly Word[]): boolean =>
  // The shell itself looks for the names that a wildcard stands for, whatever the program does with them.
  words.some((w) => (w.glob || !TEXT_ONLY.has(name)) && (/(?:^|=)(?:\/\/|\/\?|\\\\)/.test(w.text) || (/:\/\//.test(w.text) && !PATTERNS.has(name))))
