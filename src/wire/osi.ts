// SPDX-License-Identifier: Apache-2.0
//
// OSI layer tags for AIRLOCK-WIRE decisions and input builders for
// policies/primitives/osi_layer_controls.rego (entrypoint airlock/osi/decision).
//
// The tag lets telemetry and receipts group decisions by layer without
// carrying payloads: osiLayerOf(reason_code) agrees with the `layer` field the
// policy itself returns (checked against the compiled Wasm in osi.test.ts).

export type OsiLayer = 'L3/L4' | 'L6' | 'L7'
export const OSI_LAYERS: readonly OsiLayer[] = ['L3/L4', 'L6', 'L7']
export const OSI_DECISION_ENTRYPOINT = 'airlock/osi/decision'

/** The layer a reason code belongs to. Anything not network or presentation is application layer. */
export function osiLayerOf(reasonCode: string): OsiLayer {
  if (reasonCode.startsWith('ssrf_') || reasonCode.startsWith('osi_l4_')) return 'L3/L4'
  if (reasonCode.startsWith('osi_l6_')) return 'L6'
  return 'L7'
}

export interface ProxyFacts {
  readonly host: string
  readonly kind?: string
  readonly terminatesTls?: boolean
}

export function osiNetworkInput(target: { readonly host: string; readonly port?: number; readonly resolved_public?: boolean }, options: { readonly allowedLoopbackPorts?: readonly number[]; readonly proxy?: ProxyFacts } = {}) {
  return {
    layer: 'l3_l4' as const,
    target,
    allowed_loopback_ports: [...(options.allowedLoopbackPorts ?? [])],
    ...(options.proxy ? { transport: { proxy: { host: options.proxy.host, kind: options.proxy.kind ?? 'forward', terminates_tls: options.proxy.terminatesTls === true } } } : {}),
  }
}

export function osiPresentationInput(e: { readonly canonical: boolean; readonly payloadType: string; readonly alg: string; readonly algFromKeyPin: boolean; readonly taint: readonly string[] | null }) {
  return {
    layer: 'l6' as const,
    envelope: { canonical: e.canonical, payload_type: e.payloadType, alg: e.alg, alg_source: e.algFromKeyPin ? 'key_pin' : 'envelope', ...(e.taint ? { taint: [...e.taint] } : {}) },
  }
}

export function osiApplicationInput(gate: { readonly allow: boolean; readonly reason_code: string } | null, receiptSealedBeforeDispatch: boolean) {
  return { layer: 'l7' as const, l7: { receipt_sealed_before_dispatch: receiptSealedBeforeDispatch, ...(gate ? { gate } : {}) } }
}
