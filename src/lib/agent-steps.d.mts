// SPDX-License-Identifier: Apache-2.0
interface Target {
  id: string
  perProject?: boolean
  connectNote?: string
}
export function startStep(agent: Target): { title: string; note: string }
export function connectStep(agent: Target, data: { npm: string }): { title: string; code: string; note?: string }
