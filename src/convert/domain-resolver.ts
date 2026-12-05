import type { ConvertedProxy } from '../converters/envelope.ts'
import type { ClashProxyRaw } from '../schemas/clash/config.ts'
import type { Options } from './options.ts'
import type { z } from 'zod'
import { omitUndefined } from '../object.ts'

const IP_VERSION_STRATEGY = {
  dual: undefined,
  ipv4: 'ipv4_only',
  ipv6: 'ipv6_only',
  'ipv4-prefer': 'prefer_ipv4',
  'ipv6-prefer': 'prefer_ipv6',
} as const

/**
 * `ip-version` maps onto a per-outbound resolver strategy, but only once the caller has
 * named a resolver. Applied to whichever entries actually carry a server address.
 */
export function applyDomainResolver(
  envelope: ConvertedProxy,
  proxy: z.infer<typeof ClashProxyRaw>,
  options: Options,
): void {
  const resolverTag = options.outbound?.domainresolver?.tag
  const ipVersion = proxy['ip-version']
  if (ipVersion === undefined || resolverTag === undefined) {
    return
  }

  const domainResolver = omitUndefined({ server: resolverTag, strategy: IP_VERSION_STRATEGY[ipVersion] })
  for (const entry of [...envelope.outbounds, ...envelope.endpoints]) {
    if ('server' in entry && entry.server !== undefined) {
      entry.domain_resolver = domainResolver
    }
  }
}
