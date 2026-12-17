// SPDX-License-Identifier: Apache-2.0
import { useState } from 'react'
import { AlertTriangle, ChevronDown, FileCheck2, ShieldCheck } from 'lucide-react'

const IMPLEMENTED_STANDARDS = [
  { name: 'W3C WebAssembly (Wasm)', detail: 'The compiled policy binary this page actually loads and runs.' },
  { name: 'Open Policy Agent / Rego', detail: 'The policy language and evaluation semantics behind every decision.' },
  { name: 'W3C Web Cryptography API', detail: 'ECDSA P-256 keygen, sign & verify via the browser’s native crypto.subtle.' },
  { name: 'RFC 7638 (JWK Thumbprint)', detail: 'The verification-key fingerprint shown above is computed exactly to spec.' },
  { name: 'Canonical JSON (RFC 8785-style)', detail: 'Deterministic, sorted-key serialization of every receipt before it is signed.' },
  { name: 'WebAuthn / FIDO2 (W3C)', detail: 'Real passkey step-up: a native navigator.credentials assertion, verified with the authenticator’s own public key.' },
  { name: 'Origin Private File System (W3C)', detail: 'The SHA-256 hash-chained audit ledger -- local-only, nothing leaves the device.' },
  { name: 'OCSF-aligned event envelope', detail: 'Ledger entries use OCSF 1.6.0 field names and base enums (class 3003, Authorize Session) -- an alignment, not a certified OCSF integration.' },
  { name: 'Service Worker (W3C)', detail: 'Cache-first offline shell -- the policy engine keeps running with zero network.' },
]

const REFERENCED_FRAMEWORKS = [
  {
    name: 'FedRAMP High / IL5 / Sovereign Air-Gap & OMB M-24-10 / EU AI Act',
    detail: 'Architecture alignment, not a certified accreditation (Public Sector, Health & Compliance tab).',
  },
  { name: 'ISO/IEC 27001:2022, 27017 & 27018', detail: 'Control-mapping pattern (Public Sector, Health & Compliance tab).' },
  { name: 'SOC 2 Type II', detail: 'Control-mapping pattern.' },
  { name: 'HIPAA / HITRUST', detail: 'PHI minimum-necessary boundary pattern.' },
  { name: 'PCI DSS v4.0', detail: 'Redaction / DLP pattern (Banking & Fiduciary tab).' },
  { name: 'DORA', detail: 'Operational-resiliency failover pattern.' },
  { name: 'NIST AI RMF', detail: 'Control-mapping pattern.' },
  { name: 'OWASP Top 10 for LLM Applications', detail: 'Taint propagation & privilege-attenuation patterns.' },
  { name: 'SLSA provenance, SBOM, SD-JWT+DPoP & ZK schemes', detail: 'Attestation-scheme-name gates — see the trust-boundary note on each scenario that uses one.' },
]

export function AssuranceDrawer() {
  const [open, setOpen] = useState(false)

  return (
    <div className="rounded-2xl border border-zinc-800 bg-panel">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between gap-3 px-5 py-3.5 text-left"
        aria-expanded={open}
      >
        <span className="flex items-center gap-2.5">
          <FileCheck2 size={16} className="shrink-0 text-teal-400" />
          <span className="font-mono text-xs text-zinc-300">Assurance &amp; Standards</span>
        </span>
        <ChevronDown
          size={16}
          className={`shrink-0 text-zinc-500 transition-transform ${open ? 'rotate-180' : ''}`}
        />
      </button>

      {open && (
        <div className="animate-airlock-in flex flex-col gap-5 border-t border-zinc-800 px-5 py-4">
          <div className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/[0.04] p-3 text-xs text-amber-200">
            <AlertTriangle size={14} className="mt-0.5 shrink-0 text-amber-400" />
            <span>
              This is an architecture demonstration, not a certified product. Nothing below has
              been independently audited or certified for this codebase — the open standards are
              real, running mechanisms; the compliance frameworks are illustrative control-mapping
              patterns a real deployment would still need to formally validate.
            </span>
          </div>

          <div className="flex flex-col gap-2">
            <h4 className="flex items-center gap-2 font-mono text-xs tracking-widest text-emerald-400 uppercase">
              <ShieldCheck size={14} />
              Open standards implemented
            </h4>
            <ul className="flex flex-col gap-2">
              {IMPLEMENTED_STANDARDS.map((s) => (
                <li key={s.name} className="text-xs text-zinc-300">
                  <span className="font-medium text-zinc-100">{s.name}</span>
                  <span className="text-zinc-500"> — {s.detail}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="flex flex-col gap-2">
            <h4 className="font-mono text-xs tracking-widest text-zinc-500 uppercase">
              Compliance frameworks referenced (not certified)
            </h4>
            <ul className="flex flex-col gap-2">
              {REFERENCED_FRAMEWORKS.map((s) => (
                <li key={s.name} className="text-xs text-zinc-300">
                  <span className="font-medium text-zinc-100">{s.name}</span>
                  <span className="text-zinc-500"> — {s.detail}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  )
}
