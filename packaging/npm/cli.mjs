#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Package entry for the frozen proxy script. The script writes its public key and receipt log next to
// itself by default, which would be inside node_modules here, so default to a per-user folder instead.
import { homedir } from 'node:os'
import { join } from 'node:path'

if (!process.env.AIRLOCK_STATE_DIR?.trim()) process.env.AIRLOCK_STATE_DIR = join(homedir(), '.airlock')
await import('./airlock-mcp-proxy.mjs')
