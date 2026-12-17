import type { SingboxOutboundSelector, SingboxOutboundURLTest } from './groups.ts'
import { z } from 'zod'
import { SingboxOutboundAnyTls } from './anytls.ts'
import { SingboxEndpointAwg } from './awg.ts'
import { SingboxOutboundBlock } from './block.ts'
import { SingboxOutboundDirect } from './direct.ts'
import { SingboxOutboundHttp } from './http.ts'
import { SingboxOutboundHysteria } from './hysteria.ts'
import { SingboxOutboundHysteria2 } from './hysteria2.ts'
import { SingboxOutboundMasque } from './masque.ts'
import { SingboxOutboundMieru } from './mieru.ts'
import { SingboxEndpointOpenVPNClient } from './openvpn.ts'
import { SingboxOutboundShadowQuic } from './shadowquic.ts'
import { SingboxOutboundShadowsocks } from './shadowsocks.ts'
import { SingboxOutboundShadowTLS } from './shadowtls.ts'
import { SingboxOutboundSnell } from './snell.ts'
import { SingboxOutboundSocks } from './socks.ts'
import { SingboxOutboundSSH } from './ssh.ts'
import { SingboxOutboundSudoku } from './sudoku.ts'
import { SingboxEndpointTailscale } from './tailscale.ts'
import { SingboxOutboundTrojan } from './trojan.ts'
import { SingboxOutboundTrustTunnel } from './trusttunnel.ts'
import { SingboxOutboundTUIC } from './tuic.ts'
import { SingboxOutboundVLESS } from './vless.ts'
import { SingboxOutboundVmess } from './vmess.ts'
import { SingboxEndpointWireGuard } from './wireguard.ts'

const SingboxOutbounds = z.discriminatedUnion('type', [
  SingboxOutboundAnyTls,
  SingboxOutboundBlock,
  SingboxOutboundDirect,
  SingboxOutboundHttp,
  SingboxOutboundHysteria,
  SingboxOutboundHysteria2,
  SingboxOutboundMasque,
  SingboxOutboundMieru,
  SingboxOutboundShadowQuic,
  SingboxOutboundShadowsocks,
  SingboxOutboundShadowTLS,
  SingboxOutboundSnell,
  SingboxOutboundSocks,
  SingboxOutboundSSH,
  SingboxOutboundSudoku,
  SingboxOutboundTrojan,
  SingboxOutboundTrustTunnel,
  SingboxOutboundTUIC,
  SingboxOutboundVmess,
  SingboxOutboundVLESS,
])

const SingboxEndpoints = z.discriminatedUnion('type', [
  SingboxEndpointAwg,
  SingboxEndpointWireGuard,
  SingboxEndpointTailscale,
  SingboxEndpointOpenVPNClient,
])

/** Any outbound that may appear in the generated config, including the group outbounds. */
export type SingboxAnyOutbound =
  | z.infer<typeof SingboxOutbounds>
  | z.infer<typeof SingboxOutboundSelector>
  | z.infer<typeof SingboxOutboundURLTest>

export type SingboxAnyEndpoint = z.infer<typeof SingboxEndpoints>

/**
 * A sing-box config. Only `outbounds` and `endpoints` are interpreted; every other
 * top-level key (`log`, `dns`, `route`, …) is merged through untouched.
 */
export const SingboxConfigSchema = z.looseObject({
  outbounds: z.array(z.unknown()).optional(),
  endpoints: z.array(z.unknown()).optional(),
})

/** The minimum an incoming outbound must have for us to reference it from a group. */
export const SingboxTaggedOutbound = z.looseObject({
  tag: z.string(),
})

/** Top-level keys that identify a file as a sing-box config rather than a Clash one. */
const SINGBOX_CONFIG_KEYS = ['log', 'dns', 'inbounds', 'outbounds', 'endpoints', 'route'] as const

/** A document is a sing-box config when it carries at least one sing-box-only section. */
export const SingboxConfigProbe = z.looseObject({}).refine(config => SINGBOX_CONFIG_KEYS.some(key => key in config), {
  message: `expected at least one of: ${SINGBOX_CONFIG_KEYS.join(', ')}`,
})

export interface SingboxConfig {
  outbounds?: SingboxAnyOutbound[]
  endpoints?: SingboxAnyEndpoint[]
  [key: string]: unknown
}
