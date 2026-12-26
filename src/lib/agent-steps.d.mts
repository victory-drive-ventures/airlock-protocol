// SPDX-License-Identifier: Apache-2.0
interface Release {
  published: boolean
  npm: string
}
interface Target {
  id: string
  perProject?: boolean
  connectNote?: string
}
export function startStep(agent: Target, release: Release): { title: string; note: string; request: boolean }
export function connectStep(agent: Target, release: Release): { title: string; code: string; note?: string }
export function maintain(release: Release): string
