// SPDX-License-Identifier: Apache-2.0
import { useState } from 'react'
import { ChevronDown, KeyRound } from 'lucide-react'
import type { SigningKeyState } from '../hooks/useSigningKey'
import { CodeBlock } from './CodeBlock'
import { truncateMiddle } from '../lib/airlockUi'

export function VerificationKeyPanel({ signingKey }: { signingKey: SigningKeyState }) {
  const [open, setOpen] = useState(false)

  if (signingKey.phase !== 'ready') return null

  return (
    <div className="rounded-2xl border border-zinc-800 bg-panel">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between gap-3 px-5 py-3.5 text-left"
        aria-expanded={open}
      >
        <span className="flex items-center gap-2.5">
          <KeyRound size={16} className="shrink-0 text-violet-400" />
          <span className="font-mono text-xs text-zinc-300">
            Verification key{' '}
            <span className="text-zinc-500">
              {truncateMiddle(signingKey.thumbprint, 8)}
            </span>
          </span>
        </span>
        <ChevronDown
          size={16}
          className={`shrink-0 text-zinc-500 transition-transform ${open ? 'rotate-180' : ''}`}
        />
      </button>

      {open && (
        <div className="animate-airlock-in flex flex-col gap-3 border-t border-zinc-800 px-5 py-4">
          <p className="text-sm text-zinc-400">
            This ECDSA P-256 keypair is generated fresh in your browser each session and
            never leaves it as a private key. Copy the public key below alongside any
            downloaded receipt, and anyone can verify the signature independently with any
            standard ECDSA/SHA-256 verifier &mdash; without trusting this page at all.
          </p>
          <CodeBlock
            code={JSON.stringify(signingKey.publicJwk, null, 2)}
            language="json"
            filename="public_key.jwk.json"
            maxHeight="max-h-48"
          />
          <p className="font-mono text-xs text-zinc-500">
            RFC 7638 thumbprint: {signingKey.thumbprint}
          </p>
        </div>
      )}
    </div>
  )
}
