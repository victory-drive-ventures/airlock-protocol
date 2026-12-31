// SPDX-License-Identifier: Apache-2.0
// The version the Mac checks test, and its hash: AIRLOCK_VERSION, or the newest published one in the release list.
const { releases } = require('./releases/airlock-mcp.json')
const version = process.env.AIRLOCK_VERSION || Object.keys(releases).filter((v) => releases[v].published).at(-1)
if (!Object.hasOwn(releases, version)) throw new Error(`${version} is not in releases/airlock-mcp.json`)
if (!releases[version].published) throw new Error(`${version} is not on npm yet. Leave the version empty to test the newest published one. The jobs "walls on ..." need no published version`)
if (require.main === module) console.log(`${version} ${releases[version].integrity}`)
module.exports = { version }
