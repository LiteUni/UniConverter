import { z } from 'zod'
import { ClashProxyBaseVmessOrVLESS } from './common/transport.ts'

export const ClashProxyVLESS = ClashProxyBaseVmessOrVLESS.extend({
  type: z.literal('vless'),
  flow: z.string().optional(),
  security: z.enum(['tls', 'reality', 'none']).optional(),
  encryption: z.string().optional(),
  'client-version': z.string().optional(),
}).loose()
