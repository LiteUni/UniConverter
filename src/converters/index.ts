import type { SingboxVariant } from '../convert/options.ts'
import { z } from 'zod'
import { omitUndefined } from '../object.ts'
import { AnyTlsPipeline } from './anytls.ts'
import { DirectPipeline } from './direct.ts'
import { asChain, asEndpoint, asOutbound } from './envelope.ts'
import { HttpPipeline } from './http.ts'
import { HysteriaPipeline } from './hysteria.ts'
import { Hysteria2Pipeline } from './hysteria2.ts'
import { MasquePipeline } from './masque.ts'
import { MieruPipeline } from './mieru.ts'
import { OpenVPNPipeline } from './openvpn.ts'
import { RejectPipeline } from './reject.ts'
import { ShadowQuicPipeline } from './shadowquic.ts'
import { ShadowsocksPipeline } from './shadowsocks.ts'
import { SnellPipeline } from './snell.ts'
import { Socks5Pipeline } from './socks.ts'
import { SSHPipeline } from './ssh.ts'
import { SudokuPipeline } from './sudoku.ts'
import { TailscalePipeline } from './tailscale.ts'
import { TrojanPipeline } from './trojan.ts'
import { TrustTunnelPipeline } from './trusttunnel.ts'
import { TUICPipeline } from './tuic.ts'
import { createVlessPipeline, VLESSPipeline } from './vless.ts'
import { createVmessPipeline, VmessPipeline } from './vmess.ts'
import { createWireGuardPipeline, WireGuardPipeline } from './wireguard.ts'

const baseBranches = [
  AnyTlsPipeline.transform(asOutbound),
  DirectPipeline.transform(asOutbound),
  RejectPipeline.transform(asOutbound),
  HttpPipeline.transform(asOutbound),
  HysteriaPipeline.transform(asOutbound),
  Hysteria2Pipeline.transform(asOutbound),
  // Shadowsocks yields a second outbound when ShadowTLS is in play.
  ShadowsocksPipeline.transform(({ outbound, shadowTls }) =>
    shadowTls === undefined ? asOutbound(outbound) : asChain(outbound, shadowTls),
  ),
  SnellPipeline.transform(asOutbound),
  Socks5Pipeline.transform(asOutbound),
  SSHPipeline.transform(asOutbound),
  TrojanPipeline.transform(asOutbound),
  TUICPipeline.transform(asOutbound),
  TailscalePipeline.transform(asEndpoint),
  OpenVPNPipeline.transform(asEndpoint),
] as const

const upstreamProxyToOutbound = z
  .discriminatedUnion('type', [
    ...baseBranches,
    VmessPipeline.transform(asOutbound),
    VLESSPipeline.transform(asOutbound),
    WireGuardPipeline.transform(asEndpoint),
  ])
  .transform(omitUndefined)

const hiddifyProxyToOutbound = z
  .discriminatedUnion('type', [
    ...baseBranches,
    createVmessPipeline('hiddify').transform(asOutbound),
    createVlessPipeline('hiddify').transform(asOutbound),
    createWireGuardPipeline('hiddify').transform(asEndpoint),
    MieruPipeline.transform(asOutbound),
    SudokuPipeline.transform(asOutbound),
    ShadowQuicPipeline.transform(asOutbound),
    TrustTunnelPipeline.transform(asOutbound),
    MasquePipeline.transform(asOutbound),
  ])
  .transform(omitUndefined)

/**
 * Every supported protocol, as a single schema mapping a Clash proxy to the sing-box
 * outbounds and endpoints it becomes.
 *
 * One `safeParse` covers all four outcomes, so unsupported protocols, unsupported options
 * and malformed entries all take the same skip-with-a-warning path:
 *
 * - a supported, well-formed proxy      → the converted outbound(s)/endpoint
 * - an unsupported option (e.g. faketcp) → a `custom` issue raised by the converter
 * - an unknown `type`                    → an `invalid_union` discriminator issue
 * - a malformed proxy                    → the usual field-level issues
 *
 * The converters build plain object literals and let absent fields flow through as
 * `undefined`, which keeps them free of `if (x !== undefined)` boilerplate. Stripping
 * those keys once here is what makes that safe, so no converter has to do it itself.
 */
export const ProxyToOutbound = upstreamProxyToOutbound

export function proxyToOutbound(
  variant: SingboxVariant = 'upstream',
): typeof upstreamProxyToOutbound | typeof hiddifyProxyToOutbound {
  return variant === 'hiddify' ? hiddifyProxyToOutbound : upstreamProxyToOutbound
}
