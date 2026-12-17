import { z } from 'zod'
import { ClashProxyAnyTls } from './anytls.ts'
import { ClashProxyDirect } from './direct.ts'
import { ClashProxyHttp } from './http.ts'
import { ClashProxyHysteria } from './hysteria.ts'
import { ClashProxyHysteria2 } from './hysteria2.ts'
import { ClashProxyMasque } from './masque.ts'
import { ClashProxyMieru } from './mieru.ts'
import { ClashProxyOpenVPN } from './openvpn.ts'
import { ClashProxyReject } from './reject.ts'
import { ClashProxyShadowQuic } from './shadowquic.ts'
import { ClashProxyShadowsocks } from './shadowsocks.ts'
import { ClashProxySnell } from './snell.ts'
import { ClashProxySocks5 } from './socks.ts'
import { ClashProxySSH } from './ssh.ts'
import { ClashProxySudoku } from './sudoku.ts'
import { ClashProxyTailscale } from './tailscale.ts'
import { ClashProxyTrojan } from './trojan.ts'
import { ClashProxyTrustTunnel } from './trusttunnel.ts'
import { ClashProxyTUIC } from './tuic.ts'
import { ClashProxyVLESS } from './vless.ts'
import { ClashProxyVmess } from './vmess.ts'
import { ClashProxyWireGuard } from './wireguard.ts'

/**
 * Lenient shape used to identify a proxy before protocol-specific parsing.
 *
 * Only `name` and `type` are required: `direct` and `wireguard` legitimately omit
 * `server`/`port`, and a protocol that does need them reports a precise error itself.
 * The cross-cutting fields use `.catch(undefined)` so a malformed value here never
 * prevents identification.
 */
export const ClashProxyRaw = z.looseObject({
  name: z.string(),
  type: z.string(),
  server: z.string().optional().catch(undefined),
  port: z.number().optional().catch(undefined),
  udp: z.boolean().optional().catch(undefined),
  'ip-version': z.enum(['dual', 'ipv4', 'ipv6', 'ipv4-prefer', 'ipv6-prefer']).optional().catch(undefined),
  flow: z.string().optional().catch(undefined),
  tfo: z.boolean().optional().catch(undefined),
  fingerprint: z.string().optional().catch(undefined),
  'udp-relay-mode': z.string().optional().catch(undefined),
  'udp-over-stream': z.boolean().optional().catch(undefined),
})

/**
 * Proxies are held as `unknown` and validated one at a time. Typing the array element
 * here instead would mean a single malformed proxy fails the whole array, silently
 * dropping every other proxy in the subscription.
 */
export const Clash = z.looseObject({
  proxies: z.array(z.unknown()).optional(),
})

/** A document is a Clash config when it carries a `proxies` list. */
export const ClashConfigProbe = z.looseObject({
  proxies: z.array(z.unknown()),
})

const proxySchemas: ReadonlyMap<string, z.ZodObject<z.core.$ZodShape, z.core.$ZodObjectConfig>> = new Map(
  [
    ClashProxyAnyTls,
    ClashProxyDirect,
    ClashProxyHttp,
    ClashProxyHysteria,
    ClashProxyHysteria2,
    ClashProxyMasque,
    ClashProxyMieru,
    ClashProxyOpenVPN,
    ClashProxyReject,
    ClashProxyShadowQuic,
    ClashProxyShadowsocks,
    ClashProxySnell,
    ClashProxySocks5,
    ClashProxySSH,
    ClashProxySudoku,
    ClashProxyTailscale,
    ClashProxyTrojan,
    ClashProxyTrustTunnel,
    ClashProxyTUIC,
    ClashProxyVLESS,
    ClashProxyVmess,
    ClashProxyWireGuard,
  ].map(schema => [schema.shape.type.value, schema]),
)

/** Protocol-specific schema for known types, falling back to `ClashProxyRaw` so unknown proxies still keep string fields */
export function clashProxySchema(type: unknown): z.ZodObject<z.core.$ZodShape, z.core.$ZodObjectConfig> {
  return (typeof type === 'string' ? proxySchemas.get(type) : undefined) ?? ClashProxyRaw
}
