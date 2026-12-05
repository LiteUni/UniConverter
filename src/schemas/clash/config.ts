import { z } from 'zod'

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
