// SPDX-License-Identifier: Apache-2.0
import { ShieldCheck } from 'lucide-react'
import {
  CORE_PROTOCOL_SCENARIOS,
  CONSUMER_TABS,
  INSTITUTIONAL_TABS,
  type ScenarioSpec,
  type ScenarioTab,
} from '../lib/airlock'
import { ACTION_ICONS } from '../lib/airlockUi'

function SummaryCard({ scenario }: { scenario: ScenarioSpec }) {
  const Icon = ACTION_ICONS[scenario.input.action]
  return (
    <div className="flex items-start gap-3 rounded-xl border border-zinc-800 bg-panel p-4">
      <Icon size={18} className="mt-0.5 shrink-0 text-teal-400" />
      <div className="flex flex-col gap-1">
        <h4 className="font-display text-sm font-medium text-zinc-100">{scenario.title}</h4>
        <p className="text-xs text-zinc-400">{scenario.policySummary}</p>
      </div>
    </div>
  )
}

function Group({ label, scenarios }: { label: string; scenarios: ScenarioSpec[] }) {
  return (
    <section className="flex flex-col gap-3">
      <h3 className="font-mono text-xs font-semibold tracking-wide text-zinc-500">
        {label.toUpperCase()}
      </h3>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        {scenarios.map((s) => (
          <SummaryCard key={s.id} scenario={s} />
        ))}
      </div>
    </section>
  )
}

/**
 * Public-demo replacement for the Drop-in Artifacts tab (VITE_PUBLIC_DEMO):
 * every scenario's enforced rule, stated in one plain-English sentence, with
 * no Rego source, no file fetches, no copy/download affordance of any kind
 * -- nothing here is the policy's actual implementation, prior to the
 * provisional patent filing. Behavior (live policy.wasm evaluation,
 * receipts, step-up) is identical to the full build; only this tab's
 * content differs from DropInArtifactsPanel.
 */
export function PolicySummaryPanel() {
  return (
    <div className="flex flex-col gap-4">
      <div className="rounded-2xl border border-zinc-800 bg-panel p-5">
        <div className="flex items-start gap-3">
          <ShieldCheck size={20} className="mt-0.5 shrink-0 text-teal-400" />
          <div>
            <h3 className="font-display text-sm font-medium text-zinc-100">Policy Overview</h3>
            <p className="text-xs text-zinc-500">
              The rule each scenario exercises, in plain English. Every evaluation to the left still
              runs against the real compiled policy &mdash; this panel just doesn&rsquo;t show that
              policy&rsquo;s source.
            </p>
          </div>
        </div>
      </div>
      <Group label="Core MCP protocol" scenarios={CORE_PROTOCOL_SCENARIOS} />
      {CONSUMER_TABS.map((t: ScenarioTab) => (
        <Group key={t.id} label={t.label} scenarios={t.scenarios} />
      ))}
      {INSTITUTIONAL_TABS.map((t: ScenarioTab) => (
        <Group key={t.id} label={t.label} scenarios={t.scenarios} />
      ))}
    </div>
  )
}
