import { z } from 'zod'
import { ClashProxyBaseVmessOrVLESS } from './common/transport.ts'

export const ClashProxyVmess = ClashProxyBaseVmessOrVLESS.extend({
  type: z.literal('vmess'),
  // Temporary workaround
  alterId: z.coerce.number(),
  cipher: z.enum(['aes-128-gcm', 'chacha20-poly1305', 'auto', 'none', 'zero']),
  'global-padding': z.boolean().optional(),
  'authenticated-length': z.boolean().optional(),
})
