// SPDX-License-Identifier: Apache-2.0
import { useState } from 'react'
import { Check, Copy } from 'lucide-react'

type Language = 'json' | 'rego' | 'yaml' | 'js'

interface TokenRule {
  type: string
  re: RegExp
}

const RULES: Record<Language, TokenRule[]> = {
  json: [
    { type: 'ws', re: /\s+/ },
    { type: 'key', re: /"(?:\\.|[^"\\])*"(?=\s*:)/ },
    { type: 'string', re: /"(?:\\.|[^"\\])*"/ },
    { type: 'number', re: /-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/ },
    { type: 'boolean', re: /\b(?:true|false|null)\b/ },
    { type: 'punctuation', re: /[{}[\]:,]/ },
  ],
  rego: [
    { type: 'ws', re: /\s+/ },
    { type: 'comment', re: /#[^\n]*/ },
    { type: 'string', re: /"(?:\\.|[^"\\])*"/ },
    { type: 'number', re: /-?\d+(?:\.\d+)?\b/ },
    {
      type: 'keyword',
      re: /\b(?:package|import|default|if|else|not|some|every|in|as|with|contains|function)\b/,
    },
    { type: 'boolean', re: /\b(?:true|false|null)\b/ },
    {
      type: 'builtin',
      re: /\b(?:object\.get|sort|count|sprintf|input|data|rego\.v1)\b/,
    },
    { type: 'punctuation', re: /[{}[\]().,;|]/ },
    { type: 'operator', re: /:=|==|!=|>=|<=|[+\-*/%<>=]/ },
  ],
  yaml: [
    { type: 'ws', re: /\s+/ },
    { type: 'comment', re: /#[^\n]*/ },
    { type: 'key', re: /[A-Za-z0-9_.@"-]+(?=:)/ },
    { type: 'string', re: /"(?:\\.|[^"\\])*"/ },
    { type: 'punctuation', re: /[:|>-]/ },
  ],
  js: [
    { type: 'ws', re: /\s+/ },
    { type: 'comment', re: /\/\/[^\n]*/ },
    { type: 'string', re: /`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/ },
    { type: 'number', re: /\b\d+(?:\.\d+)?\b/ },
    {
      type: 'keyword',
      re: /\b(?:import|from|const|let|await|async|function|return|if|else|new|throw|export|default|for|of)\b/,
    },
    { type: 'builtin', re: /\b(?:crypto|subtle|JSON|console|process|Buffer)\b/ },
    { type: 'punctuation', re: /[{}[\]();,.]/ },
    { type: 'operator', re: /=>|===|!==|[+\-*/%<>=!&|]/ },
  ],
}

const TOKEN_CLASSES: Record<string, string> = {
  key: 'text-teal-300',
  string: 'text-emerald-300',
  number: 'text-amber-300',
  boolean: 'text-orange-300',
  keyword: 'text-sky-300',
  builtin: 'text-violet-300',
  comment: 'text-zinc-500 italic',
  punctuation: 'text-zinc-500',
  operator: 'text-zinc-300',
  text: 'text-zinc-200',
  ws: '',
}

// Pre-anchored once at module load, from this file's own fixed regex table
// above -- never from `language` or any other runtime value -- so the hot
// loop below only ever executes a regex literal, not one assembled per call.
const ANCHORED_RULES: Record<Language, { type: string; anchored: RegExp }[]> = Object.fromEntries(
  (Object.entries(RULES) as [Language, TokenRule[]][]).map(([language, rules]) => [
    language,
    // False positive below: `rule.re` is always one of the hardcoded RegExp
    // literals in the RULES table above (this same file, module scope) --
    // never user- or network-controlled input. Every pattern there is
    // already a simple, non-backtracking character class/alternation
    // reviewed for ReDoS; this just anchors it once.
    rules.map((rule) => ({
      type: rule.type,
      anchored: new RegExp(`^(?:${rule.re.source})`), // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp
    })),
  ]),
) as Record<Language, { type: string; anchored: RegExp }[]>

function tokenize(code: string, language: Language): { type: string; text: string }[] {
  const rules = ANCHORED_RULES[language]
  const tokens: { type: string; text: string }[] = []
  let rest = code

  while (rest.length > 0) {
    let matched = false
    for (const rule of rules) {
      const m = rule.anchored.exec(rest)
      if (m && m[0].length > 0) {
        tokens.push({ type: rule.type, text: m[0] })
        rest = rest.slice(m[0].length)
        matched = true
        break
      }
    }
    if (!matched) {
      tokens.push({ type: 'text', text: rest[0] })
      rest = rest.slice(1)
    }
  }

  return tokens
}

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)

  return (
    <button
      type="button"
      onClick={() => {
        void navigator.clipboard.writeText(text).then(() => {
          setCopied(true)
          setTimeout(() => setCopied(false), 1500)
        })
      }}
      className="flex items-center gap-1.5 rounded-[10px] border border-zinc-700 px-3 py-1 font-mono text-xs text-zinc-300 transition-colors hover:border-zinc-500"
    >
      {copied ? <Check size={12} /> : <Copy size={12} />}
      {copied ? 'copied' : 'copy'}
    </button>
  )
}

export function CodeBlock({
  code,
  language,
  filename,
  maxHeight = 'max-h-96',
}: {
  code: string
  language: Language
  filename?: string
  maxHeight?: string
}) {
  const tokens = tokenize(code, language)

  return (
    <div className="overflow-hidden rounded-xl border border-zinc-800 bg-black/40">
      {filename && (
        <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-2">
          <span className="font-mono text-xs text-zinc-500">{filename}</span>
          <CopyButton text={code} />
        </div>
      )}
      <pre className={`overflow-auto p-4 font-mono text-xs leading-relaxed ${maxHeight}`}>
        <code>
          {tokens.map((token, i) => (
            <span key={i} className={TOKEN_CLASSES[token.type] ?? TOKEN_CLASSES.text}>
              {token.text}
            </span>
          ))}
        </code>
      </pre>
      {!filename && (
        <div className="flex justify-end border-t border-zinc-800 px-3 py-2">
          <CopyButton text={code} />
        </div>
      )}
    </div>
  )
}
