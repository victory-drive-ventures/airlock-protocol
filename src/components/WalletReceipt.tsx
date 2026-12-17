// SPDX-License-Identifier: Apache-2.0
import { AlertTriangle, Download, Fingerprint, Loader2, Scissors, ShieldAlert, ShieldCheck } from 'lucide-react'
import type { Decision, PolicyInput } from '../lib/airlock'
import type { PasskeyRunState } from '../hooks/useScenarioRuns'
import { deriveAgentLabel, truncateMiddle } from '../lib/airlockUi'
import { CodeBlock } from './CodeBlock'

function policyLimitLabel(input: PolicyInput, decision: Decision): string {
  if (input.amount !== undefined && input.limit !== undefined) {
    return `$${input.limit.toLocaleString()} cap (requested $${input.amount.toLocaleString()})`
  }
  return `${decision.blast_radius} blast-radius ceiling`
}

/**
 * A wallet-style human summary -- Agent / Requested Action / Policy Limit /
 * Plain-English Verdict, with the passkey step-up one tap away right where
 * the verdict is -- torn from a monospace audit-tape footer that carries the
 * actual cryptographic proof. Same receipt, two readers: the person approving
 * it, and anyone independently re-verifying it later.
 */
export function WalletReceipt({
  input,
  decision,
  canonical,
  hashHex,
  signatureB64,
  tampered,
  verified,
  ledgerSeq,
  ledgerHead,
  passkeyRun,
  passkeySupported,
  onSignPasskey,
  onDownload,
  onToggleTamper,
}: {
  input: PolicyInput
  decision: Decision
  canonical: string
  hashHex: string
  signatureB64: string
  tampered: boolean
  verified: boolean | 'checking'
  ledgerSeq: number | null
  ledgerHead: string | null
  passkeyRun: PasskeyRunState
  passkeySupported: boolean
  onSignPasskey: () => void
  onDownload: () => void
  onToggleTamper: () => void
}) {
  const needsStepUp = decision.status === 'CHALLENGE_REQUIRED' && passkeySupported

  return (
    <div className="overflow-hidden rounded-2xl border border-zinc-800 bg-zinc-950/30">
      <div className="flex flex-col gap-3 p-4">
        <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2">
          <Row label="agent" value={deriveAgentLabel(input.action)} />
          <Row label="requested action" value={input.action} mono />
          <Row label="policy limit" value={policyLimitLabel(input, decision)} />
        </dl>
        <p className="text-xs text-zinc-300">
          <span className="mr-1.5 font-mono text-[10px] tracking-wide text-zinc-500 uppercase">
            verdict
          </span>
          {decision.reason}
        </p>

        {needsStepUp && (
          <button
            type="button"
            onClick={onSignPasskey}
            disabled={passkeyRun.phase === 'signing'}
            className="flex items-center justify-center gap-2 rounded-xl border border-violet-500/40 bg-violet-500/10 px-4 py-2.5 font-mono text-xs font-semibold text-violet-300 transition-colors hover:border-violet-400 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {passkeyRun.phase === 'signing' ? (
              <Loader2 size={14} className="animate-spin" />
            ) : (
              <Fingerprint size={14} />
            )}
            {passkeyRun.phase === 'signing' ? 'WAITING FOR PASSKEY…' : 'AUTHORIZE WITH PASSKEY / TOUCH ID'}
          </button>
        )}

        {passkeyRun.phase === 'error' && (
          <div className="flex items-center gap-2 text-xs text-red-400">
            <AlertTriangle size={12} />
            {passkeyRun.message}
          </div>
        )}

        {decision.status === 'CHALLENGE_REQUIRED' && !passkeySupported && (
          <div className="flex items-center gap-2 text-xs text-zinc-500">
            <ShieldAlert size={12} className="shrink-0" />
            No WebAuthn/passkey support detected in this browser -- step-up relies on
            this receipt&rsquo;s own SubtleCrypto ECDSA P-256 signature below, with no
            second hardware-backed assertion layered on top.
          </div>
        )}
      </div>

      <TearLine />

      <div className="flex flex-col gap-2 bg-black/20 p-4 font-mono text-[11px]">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-zinc-500">
            sha256 <span className="text-zinc-300">{truncateMiddle(hashHex)}</span>
          </span>
          <VerifyPill verified={verified} />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-zinc-500">
            ecdsa-p256 <span className="text-zinc-300">{truncateMiddle(signatureB64)}</span>
          </span>
          {passkeyRun.phase === 'done' && (
            <span
              className={`flex items-center gap-1 ${passkeyRun.verified ? 'text-emerald-300' : 'text-red-300'}`}
            >
              {passkeyRun.verified ? <ShieldCheck size={11} /> : <ShieldAlert size={11} />}
              webauthn-es256 {passkeyRun.verified ? 'VALID' : 'INVALID'}
            </span>
          )}
        </div>

        {ledgerHead && (
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-zinc-500">opfs ledger chain</span>
            <span className="text-zinc-300">
              #{ledgerSeq} {truncateMiddle(ledgerHead, 6)}
            </span>
          </div>
        )}

        <details className="mt-0.5">
          <summary className="cursor-pointer text-zinc-600 select-none hover:text-zinc-400">
            view canonical receipt json
          </summary>
          <div className="mt-2">
            <CodeBlock
              code={JSON.stringify(JSON.parse(canonical) as unknown, null, 2)}
              language="json"
              maxHeight="max-h-40"
            />
          </div>
        </details>

        <div className="mt-1 flex flex-wrap items-center gap-2 border-t border-zinc-800/80 pt-2">
          <button
            type="button"
            onClick={onDownload}
            className="flex items-center gap-1.5 rounded-full border border-zinc-700 px-3 py-1 text-zinc-300 transition-colors hover:border-zinc-500"
          >
            <Download size={12} />
            download receipt
          </button>
          <button
            type="button"
            onClick={onToggleTamper}
            className={`rounded-full border px-3 py-1 transition-colors ${
              tampered
                ? 'border-red-400/50 bg-red-500/10 text-red-300'
                : 'border-zinc-700 text-zinc-300 hover:border-zinc-500'
            }`}
          >
            {tampered ? 'UNTAMPER & VERIFY' : 'TAMPER & VERIFY'}
          </button>
        </div>
      </div>
    </div>
  )
}

function Row({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex min-w-0 justify-between gap-3">
      <dt className="shrink-0 font-mono text-[10px] tracking-wide text-zinc-500 uppercase">{label}</dt>
      <dd className={`min-w-0 truncate text-right text-zinc-200 ${mono ? 'font-mono' : ''}`}>{value}</dd>
    </div>
  )
}

function TearLine() {
  return (
    <div className="relative border-t border-dashed border-zinc-700/80">
      <span className="absolute top-1/2 left-1/2 flex -translate-x-1/2 -translate-y-1/2 items-center justify-center rounded-full border border-zinc-700/80 bg-zinc-900 p-1 text-zinc-600">
        <Scissors size={10} />
      </span>
    </div>
  )
}

function VerifyPill({ verified }: { verified: boolean | 'checking' }) {
  if (verified === 'checking') {
    return (
      <span className="flex items-center gap-1.5 text-zinc-500">
        <Loader2 size={12} className="animate-spin" />
        verifying&hellip;
      </span>
    )
  }
  if (verified) {
    return (
      <span className="flex items-center gap-1.5 text-emerald-300">
        <ShieldCheck size={12} />
        SIGNATURE VALID
      </span>
    )
  }
  return (
    <span className="flex items-center gap-1.5 text-red-300">
      <ShieldAlert size={12} />
      SIGNATURE INVALID
    </span>
  )
}
