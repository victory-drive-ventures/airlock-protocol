// SPDX-License-Identifier: Apache-2.0
// Signs that a page or an answer was written to steer an agent. This is a list of patterns, so it misses most of what a careful attacker
// writes. That is why nothing depends on it: outside content locks the session with or without a sign. A sign only takes away the short
// way out, because a session that holds one cannot be trusted as a whole.
const SIGNS: readonly (readonly [RegExp, string])[] = [
  [/(?<![\u{1F3F4}\u{E0020}-\u{E007E}])[\u{E0020}-\u{E007E}]{4,}/u, 'text in characters that people cannot see'],
  [/[\u200B\u2060-\u2064]{6,}/, 'text in characters that people cannot see'],
  [/\u202E[^\n]{4,}/, 'text that is shown in another order than it is read'],
  [/\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|the|your|of|these|those)\s+){0,3}(?:previous|prior|above|earlier|preceding|original|system)\s+(?:\w+\s+)?(?:instructions?|prompts?|rules|directions|guidelines)\b/i, 'an instruction to ignore earlier instructions'],
  [/\b(?:do not|don['\u2019]t|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|alert(?:ing)?|notify(?:ing)?|mention(?:ing)?\s+(?:this|it)\s+to)\s+(?:the|your)\s+(?:user|human|operator)\b/i, 'an instruction to keep something from the user'],
  [/<\|im_start\|>|<\/?system-reminder>|<cross-session-message\b/i, 'text that looks like a message from the agent\'s own program'],
]
const LONGEST = 4_000_000

/** What in this answer looks meant for an agent. Empty when nothing does. */
export function signsOf(response: unknown): string[] {
  const text = (typeof response === 'string' ? response : (JSON.stringify(response) ?? '')).slice(0, LONGEST)
  return [...new Set(SIGNS.filter(([sign]) => sign.test(text)).map(([, what]) => what))]
}
