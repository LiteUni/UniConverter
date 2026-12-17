import { z } from 'zod'
import { ClashProxyBase } from './base.ts'

export const ClashRealityOpts = z.object({
  'public-key': z.string(),
  'short-id': z.string().optional(),
  'spider-x': z.string().optional(),
})

export const ClashEchOpts = z.object({
  enable: z.boolean(),
  config: z.string().optional(),
  'query-server-name': z.string().optional(),
})

/**
 * Fields shared by every proxy that can carry a TLS layer.
 *
 * `fingerprint`/`client-fingerprint`/`reality-opts`/`ech-opts` live here rather than on
 * individual protocols so that a single TLS converter can handle them for every protocol;
 * previously REALITY was only wired up for Hysteria2, which cannot even use it
 */
export const ClashProxyBaseTLS = ClashProxyBase.extend({
  tls: z.boolean().optional().meta({
    description: 'Only exists on the following optionally tls-enabled proxies: http, socks, v2ray protocols',
  }),
  'skip-cert-verify': z.boolean().optional(),
  alpn: z.array(z.string()).optional(),
  servername: z.string().optional().meta({
    deprecated: true,
    description: 'Only used by v2ray protocols',
  }),
  sni: z.string().optional(),
  fingerprint: z.string().optional().meta({
    description: 'Certificate pinning, not a uTLS profile: mihomo hashes the whole certificate',
  }),
  'client-fingerprint': z.string().optional(),
  'reality-opts': ClashRealityOpts.optional(),
  'ech-opts': ClashEchOpts.optional(),
  // The client half of a mutual-TLS pair, not a CA to trust.
  certificate: z.string().optional(),
  'private-key': z.string().optional(),
})

export type ClashProxyBaseTLSInput = z.infer<typeof ClashProxyBaseTLS>
