import { z } from 'zod'
import { SingboxOutbound, SingboxNetworkField } from './common/base.ts'

/**
 * Snell. New in sing-box 1.14.0, which implements versions 4 and 6; mihomo speaks 1-5, so
 * only 4 overlaps and only 4 is ever emitted.
 *
 * `version` is required; sing-box has no default and reports "snell: missing version". The
 * obfuscation fields are decoded per version: `obfs_mode`/`obfs_host` belong to 4, and the
 * `mode` of version 6 is an unknown field here, so it is deliberately absent.
 */
export const SingboxOutboundSnell = SingboxOutbound.extend({
  ...SingboxNetworkField,
  type: z.literal('snell'),
  version: z.literal(4),
  psk: z.string(),
  userkey: z.string().optional(),
  reuse: z.boolean().optional(),
  obfs_mode: z.enum(['none', 'http', 'tls']).optional(),
  obfs_host: z.string().optional(),
})
