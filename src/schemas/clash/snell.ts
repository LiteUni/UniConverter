import { z } from 'zod'
import { ClashProxyBase } from './common/base.ts'

/**
 * Snell. sing-box implements versions 4 and 6 only, while mihomo speaks 1-5, so just
 * version 4 overlaps; the converter reports the rest as unsupported.
 */
export const ClashProxySnell = ClashProxyBase.extend({
  type: z.literal('snell'),
  psk: z.string(),
  version: z.coerce.number().optional(),
  reuse: z.boolean().optional(),
  'obfs-opts': z
    .object({
      mode: z.string().optional(),
      host: z.string().optional(),
      password: z.string().optional(),
      version: z.coerce.number().optional(),
    })
    .optional(),
})
