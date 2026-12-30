// SPDX-License-Identifier: Apache-2.0
// A QR code for a short address, so that nobody has to type it on a phone. Bytes only, error correction level L, versions 1 to 5
// (ISO/IEC 18004). In these sizes the data is one block, which keeps this small.

/** Codewords for data and for error correction, by version. */
const SIZES = [[19, 7], [34, 10], [55, 15], [80, 20], [108, 26]] as const

/** The remainder that lets a reader repair damage: Reed-Solomon over GF(256) with the polynomial 0x11d. */
export function correction(data: readonly number[], count: number): number[] {
  const times = (a: number, b: number): number => {
    let r = 0
    for (let i = 7; i >= 0; i--) r = ((r << 1) ^ ((r >> 7) * 0x11d) ^ (((b >> i) & 1) * a)) & 0x1ff
    return r & 0xff
  }
  const divisor = [...Array<number>(count - 1).fill(0), 1]
  for (let i = 0, root = 1; i < count; i++, root = times(root, 2)) for (let j = 0; j < count; j++) divisor[j] = times(divisor[j]!, root) ^ (divisor[j + 1] ?? 0)
  const rest = Array<number>(count).fill(0)
  for (const byte of data) {
    const factor = byte ^ rest.shift()!
    rest.push(0)
    divisor.forEach((d, i) => (rest[i]! ^= times(d, factor)))
  }
  return rest
}

const MASKS: ((x: number, y: number) => boolean)[] = [
  (x, y) => (x + y) % 2 === 0,
  (_, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
  (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
]

/** Dark squares are true. Undefined when the text is too long. */
export function qr(text: string, only?: number): boolean[][] | undefined {
  const bytes = [...Buffer.from(text, 'utf8')]
  const version = SIZES.findIndex(([room]) => bytes.length + 2 <= room) + 1
  if (!version) return
  const [room, repair] = SIZES[version - 1]!
  // The mode (4 bits), the length (8), the bytes, and 4 zero bits: always whole codewords.
  const nibbles = [4, bytes.length >> 4, bytes.length & 15, ...bytes.flatMap((b) => [b >> 4, b & 15]), 0]
  const data = Array.from({ length: nibbles.length / 2 }, (_, i) => (nibbles[2 * i]! << 4) | nibbles[2 * i + 1]!)
  for (let i = 0; data.length < room; i++) data.push(i % 2 ? 0x11 : 0xec)
  const words = [...data, ...correction(data, repair)]

  const size = 17 + 4 * version
  const grid = Array.from({ length: size }, () => Array<boolean | undefined>(size).fill(undefined))
  const set = (x: number, y: number, dark: boolean): void => {
    if (x >= 0 && y >= 0 && x < size && y < size) grid[y]![x] = dark
  }
  for (let i = 0; i < size; i++) {
    set(6, i, i % 2 === 0)
    set(i, 6, i % 2 === 0)
  }
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]] as const)
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) set(cx + dx, cy + dy, ![2, 4].includes(Math.max(Math.abs(dx), Math.abs(dy))))
  if (version > 1) for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(size - 7 + dx, size - 7 + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1)
  /** Which mask it is, and the level, twice. */
  const format = (g: (boolean | undefined)[][], mask: number): void => {
    const value = (1 << 3) | mask
    let rest = value
    for (let i = 0; i < 10; i++) rest = (rest << 1) ^ ((rest >> 9) * 0x537)
    const bits = ((value << 10) | rest) ^ 0x5412
    const bit = (i: number): boolean => ((bits >> i) & 1) === 1
    for (let i = 0; i < 15; i++) {
      g[i < 6 ? i : i < 8 ? i + 1 : size - 15 + i]![8] = bit(i)
      g[8]![i < 8 ? size - 1 - i : i === 8 ? 7 : 14 - i] = bit(i)
    }
    g[size - 8]![8] = true
  }
  format(grid, 0)
  const free = grid.map((row) => row.map((v) => v === undefined))
  let n = 0
  for (let right = size - 1; right > 0; right -= 2) {
    if (right === 6) right = 5
    for (let i = 0; i < size; i++)
      for (const x of [right, right - 1]) {
        const y = ((right + 1) & 2) === 0 ? size - 1 - i : i
        if (!free[y]![x]) continue
        grid[y]![x] = (((words[n >> 3] ?? 0) >> (7 - (n & 7))) & 1) === 1
        n++
      }
  }
  const masked = MASKS.map((m, k) => {
    const g = grid.map((row, y) => row.map((v, x) => (free[y]![x] ? v !== m(x, y) : v)))
    format(g, k)
    return g as boolean[][]
  })
  return only === undefined ? masked.reduce((a, b) => (trouble(b) < trouble(a) ? b : a)) : masked[only]
}

/** How hard a pattern is to read: long runs, blocks, shapes like the corners, and too much of one colour. */
function trouble(g: boolean[][]): number {
  const size = g.length
  let sum = 0
  for (const lines of [g, g.map((_, x) => g.map((row) => row[x]!))])
    for (const line of lines) {
      const s = line.map((v) => (v ? '1' : '0')).join('')
      for (const run of s.match(/0{5,}|1{5,}/g) ?? []) sum += run.length - 2
      for (let i = 0; i + 11 <= size; i++) if (['10111010000', '00001011101'].includes(s.slice(i, i + 11))) sum += 40
    }
  for (let y = 1; y < size; y++) for (let x = 1; x < size; x++) if (g[y]![x] === g[y - 1]![x] && g[y]![x] === g[y]![x - 1] && g[y]![x] === g[y - 1]![x - 1]) sum += 3
  const dark = g.flat().filter(Boolean).length / size ** 2
  return sum + 10 * Math.floor(Math.abs(dark - 0.5) * 20)
}

/** Two rows a line, black on white whatever the terminal's own colours are, with the empty edge that a camera needs. */
export function drawn(text: string): string {
  const code = qr(text)
  if (!code) return ''
  const at = (x: number, y: number): boolean => code[y]?.[x] ?? false
  const lines: string[] = []
  for (let y = -4; y < code.length + 4; y += 2) {
    let line = ''
    for (let x = -4; x < code.length + 4; x++) line += at(x, y) ? (at(x, y + 1) ? '█' : '▀') : at(x, y + 1) ? '▄' : ' '
    lines.push(`\x1b[38;5;16;48;5;231m${line}\x1b[0m`)
  }
  return `${lines.join('\n')}\n`
}
