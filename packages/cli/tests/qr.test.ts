// SPDX-License-Identifier: Apache-2.0
// The hashes come from another QR encoder (qrcode-terminal 0.12.0), which made the same squares for 109 texts with each of the 8 masks.
import { createHash } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { correction, drawn, qr } from '../src/qr'

const hash = (g: boolean[][]): string => createHash('sha256').update(g.map((r) => r.map(Number).join('')).join()).digest('hex').slice(0, 16)
const HASHES: [number, string[]][] = [
  [17, ['04313989e7645d00', 'edcdb5f365fe37b0', '98ac92562bc83f4b', '7eb444a3f3c9ad26', '3dfbabe54c0da9fb', '55faa4ec025fafe6', 'b1c2c059b6c03d43', 'ab32f69d8252d96e']],
  [32, ['223853c7f6b8b6a6', '41eb689a5a137361', '183e8460f30bf04c', 'c5bca81b51612ae0', '29544371b26d8746', '31dcb3ca190a4242', '2ae6dc04bafe126d', '210fbb7330eab1a5']],
  [53, ['eef4a55ac543166a', 'ba077adc10a0663c', '56a0395d3f44e676', '5050273e139c163e', '39e5df562ea565f1', '8dd678ebca8078cb', '4228d869428b3477', '4f872592fc5f1ae9']],
  [78, ['109e5502cd26f843', '95a29f21faca4236', '079a79f11b476299', '0da97ba34f1beddf', '0064b3155974e603', '062640958c2d7a02', 'dc84a22295a596f1', 'f865b4544acc1d30']],
  [106, ['6fdd80ec418361b4', 'd225e0a300ec7407', '35fdd4be8ab83b47', '7b990be0fd02ccb9', 'd986c0eaee931f1c', 'efb63f2f22193a27', 'c1f62bc2376f98bd', 'c48dde645fc7f4ab']],
]

describe('the QR code of an address', () => {
  it('repairs like the standard says', () => {
    // The well-known example: HELLO WORLD, version 1-M.
    expect(correction([32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17], 10)).toEqual([196, 35, 39, 119, 235, 215, 231, 226, 93, 23])
  })
  it.each(HASHES)('is the same as another encoder makes: %i letters', (length, masks) => {
    const text = 'https://laptop.example.ts.net/#'.repeat(5).slice(0, length)
    expect(Array.from({ length: 8 }, (_, m) => hash(qr(text, m)!))).toEqual(masks)
    expect(masks).toContain(hash(qr(text)!))
  })
  it('draws nothing for a text that is too long', () => {
    expect([qr('x'.repeat(107)), drawn('x'.repeat(107))]).toEqual([undefined, ''])
    expect(drawn('x'.repeat(106)).split('\n')).toHaveLength((37 + 8 + 1) / 2 + 1)
  })
})
