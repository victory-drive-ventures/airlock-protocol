// SPDX-License-Identifier: Apache-2.0
import { useState } from 'react'
import { BadgeCheck, Download, Loader2, ShieldAlert } from 'lucide-react'
import { canonicalStringify, verifyCanonicalJson } from '../lib/crypto'
import { guardrailLabel, type SignedCertificate } from '../lib/certificate'
import { truncateMiddle } from '../lib/airlockUi'

/**
 * The visible face of an AirLock Server Certificate. Every field on it is
 * read from the signed certificate body; the "Verify" button re-checks the
 * ES256 signature in-browser, and "Forge" flips the guardrail score to show
 * the signature break.
 */
export function CertificateCard({
  signed,
  publicKey,
  publicJwk,
}: {
  signed: SignedCertificate
  publicKey: CryptoKey
  publicJwk: JsonWebKey
}) {
  const c = signed.certificate
  const [check, setCheck] = useState<'idle' | 'checking' | 'valid' | 'invalid'>('idle')
  const [forged, setForged] = useState(false)
  const g = guardrailLabel(c.posture.guardrail_score)
  const total = c.posture.allow + c.posture.step_up + c.posture.deny || 1

  async function verify(nextForged: boolean) {
    setForged(nextForged)
    setCheck('checking')
    const body = nextForged ? { ...c, posture: { ...c.posture, guardrail_score: 100, deny: 0 } } : c
    const ok = await verifyCanonicalJson(publicKey, canonicalStringify(body), signed.signature_b64)
    setCheck(ok ? 'valid' : 'invalid')
  }

  function download() {
    const bundle = { certificate: c, signature_b64: signed.signature_b64, public_key_jwk: publicJwk, algorithm: 'ECDSA_P256_SHA256' }
    const url = URL.createObjectURL(new Blob([JSON.stringify(bundle, null, 2) + '\n'], { type: 'application/json' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `airlock-cert-${c.subject.server}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <article className="seal-border relative w-[340px] shrink-0 snap-start overflow-hidden rounded-[22px] bg-[#080a12] text-zinc-200">
      <Guilloche seed={c.serial} />
      <div className="relative flex flex-col gap-3 p-5">
        <header className="flex items-start justify-between gap-3">
          <div>
            <p className="font-mono text-[9px] tracking-[0.3em] text-teal-300/80 uppercase">AirLock · Server certificate</p>
            <h4 className="font-display mt-1 truncate text-[22px] leading-tight font-semibold text-white">{c.subject.server}</h4>
            <p className="font-mono text-[10px] text-zinc-500">
              {c.subject.transport} · {c.context}
            </p>
          </div>
          <ScoreRing score={c.posture.guardrail_score} />
        </header>

        <div className="flex items-center justify-between">
          <span className={`font-display text-[13px] font-semibold ${g.tone}`}>{g.label}</span>
          <span className="font-mono text-[10px] text-zinc-500">
            {c.posture.tools.length} tools · {c.posture.deny} sealed · {c.posture.step_up} step-up · {c.posture.allow} pass
          </span>
        </div>
        <div className="flex h-1.5 overflow-hidden rounded-full bg-white/5">
          <span className="bg-red-400" style={{ width: `${(c.posture.deny / total) * 100}%` }} />
          <span className="bg-amber-300" style={{ width: `${(c.posture.step_up / total) * 100}%` }} />
          <span className="bg-emerald-400" style={{ width: `${(c.posture.allow / total) * 100}%` }} />
        </div>

        <dl className="grid grid-cols-[78px_1fr] gap-x-3 gap-y-1 font-mono text-[10px]">
          <dt className="text-zinc-500">serial</dt>
          <dd className="truncate text-zinc-300">{truncateMiddle(c.serial, 10)}</dd>
          <dt className="text-zinc-500">policy</dt>
          <dd className="truncate text-zinc-300">sha256:{truncateMiddle(c.policy.sha256, 8)}</dd>
          <dt className="text-zinc-500">tool map</dt>
          <dd className="truncate text-zinc-300">sha256:{truncateMiddle(c.tool_map_sha256, 8)}</dd>
          <dt className="text-zinc-500">issuer</dt>
          <dd className="truncate text-zinc-300">ES256 kid {truncateMiddle(c.issuer.kid, 6)}</dd>
          <dt className="text-zinc-500">valid</dt>
          <dd className="text-zinc-300">
            {c.issued_at.slice(0, 10)} → {c.not_after.slice(0, 10)}
          </dd>
        </dl>

        <div className="flex items-center gap-2 border-t border-white/5 pt-3">
          <button
            type="button"
            onClick={() => void verify(false)}
            className="flex flex-1 items-center justify-center gap-1.5 rounded-full bg-white py-1.5 text-[11.5px] font-semibold text-zinc-900"
          >
            {check === 'checking' ? <Loader2 size={12} className="animate-spin" /> : <BadgeCheck size={13} />} Verify
          </button>
          <button
            type="button"
            onClick={() => void verify(!forged)}
            title="Pretend someone edited the certificate to claim a perfect score"
            className={`rounded-full border px-3 py-1.5 text-[11.5px] font-semibold ${forged ? 'border-red-400 text-red-300' : 'border-white/15 text-zinc-300 hover:border-red-400/60'}`}
          >
            {forged ? 'Un-forge' : 'Forge'}
          </button>
          <button
            type="button"
            onClick={download}
            aria-label="Download certificate"
            className="rounded-full border border-white/15 p-1.5 text-zinc-300 hover:border-teal-400/60"
          >
            <Download size={13} />
          </button>
        </div>
        {check === 'valid' && (
          <p className="flex items-center gap-1.5 font-mono text-[10.5px] text-emerald-300">
            <BadgeCheck size={12} /> Signature valid · certificate untouched
          </p>
        )}
        {check === 'invalid' && (
          <p className="flex items-center gap-1.5 font-mono text-[10.5px] text-red-300">
            <ShieldAlert size={12} /> Signature INVALID{forged ? ': the forged score was caught' : ''}
          </p>
        )}
      </div>
      <Seal />
    </article>
  )
}

function ScoreRing({ score }: { score: number }) {
  const r = 22
  const c = 2 * Math.PI * r
  const color = score >= 100 ? '#34d399' : score >= 80 ? '#5eead4' : score >= 50 ? '#fcd34d' : '#f87171'
  return (
    <div className="relative size-14 shrink-0">
      <svg viewBox="0 0 56 56" className="size-14 -rotate-90">
        <circle cx="28" cy="28" r={r} fill="none" stroke="#ffffff" strokeOpacity="0.08" strokeWidth="5" />
        <circle cx="28" cy="28" r={r} fill="none" stroke={color} strokeWidth="5" strokeLinecap="round" strokeDasharray={`${(c * score) / 100} ${c}`} />
      </svg>
      <span className="font-display absolute inset-0 flex items-center justify-center text-[14px] font-bold text-white">{score}</span>
    </div>
  )
}

/** Banknote-style guilloche, phase-shifted by the certificate serial so each one looks unique. */
function Guilloche({ seed }: { seed: string }) {
  const phase = parseInt(seed.slice(0, 4), 16) / 65535
  const lines = Array.from({ length: 14 }, (_, i) => {
    const pts: string[] = []
    for (let x = 0; x <= 340; x += 8) {
      const y = 40 + i * 22 + Math.sin(x / 26 + i * 0.6 + phase * 6.28) * 9 + Math.sin(x / 9 + phase * 3) * 2
      pts.push(`${x},${y.toFixed(1)}`)
    }
    return pts.join(' ')
  })
  return (
    <svg className="pointer-events-none absolute inset-0 h-full w-full" viewBox="0 0 340 360" preserveAspectRatio="none" aria-hidden>
      {lines.map((p, i) => (
        <polyline key={i} points={p} fill="none" stroke={i % 2 ? '#a78bfa' : '#5eead4'} strokeOpacity="0.06" strokeWidth="1" />
      ))}
    </svg>
  )
}

function Seal() {
  return (
    <svg className="pointer-events-none absolute -right-6 -bottom-6 size-28 opacity-[0.13]" viewBox="0 0 100 100" aria-hidden>
      {Array.from({ length: 36 }).map((_, i) => (
        <rect key={i} x="49" y="2" width="2" height="10" fill="#5eead4" transform={`rotate(${i * 10} 50 50)`} />
      ))}
      <circle cx="50" cy="50" r="30" fill="none" stroke="#5eead4" strokeWidth="2" />
      <rect x="38" y="32" width="6" height="36" rx="3" fill="#f87171" />
      <rect x="56" y="32" width="6" height="36" rx="3" fill="#5eead4" />
    </svg>
  )
}
