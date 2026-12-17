import { z } from 'zod'
import { ClashProxyBaseVmessOrVLESS } from './common/transport.ts'

const ClashMkcpOpts = z.object({
  mtu: z.number().int().positive().optional(),
  tti: z.number().int().positive().optional(),
  'uplink-capacity': z.number().int().positive().optional(),
  'downlink-capacity': z.number().int().positive().optional(),
  congestion: z.boolean().optional(),
  'write-buffer': z.number().int().positive().optional(),
  'read-buffer': z.number().int().positive().optional(),
  seed: z.string().optional(),
  header: z.string().optional(),
})

export const ClashProxyVmess = ClashProxyBaseVmessOrVLESS.extend({
  type: z.literal('vmess'),
  network: z.enum(['ws', 'h2', 'http', 'grpc', 'tcp', 'kcp']).optional(),
  // Temporary workaround
  alterId: z.coerce.number(),
  cipher: z.enum(['aes-128-gcm', 'chacha20-poly1305', 'auto', 'none', 'zero']),
  'global-padding': z.boolean().optional(),
  'authenticated-length': z.boolean().optional(),
  'mkcp-opts': ClashMkcpOpts.optional(),
})
