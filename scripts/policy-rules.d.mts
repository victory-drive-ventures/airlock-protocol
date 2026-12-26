// SPDX-License-Identifier: Apache-2.0
export function policyRules(rego: string): { source_sha256: string; actions: string[]; schemes: string[]; tags: string[]; rules: { action: string | null; status: string; reason: string }[] }
