import { z } from 'zod'
import { ClashProxyBaseTLS } from './common/tls.ts'

export const ClashProxyTrustTunnel = ClashProxyBaseTLS.extend({
  type: z.literal('trusttunnel'),
  username: z.string().min(1),
  password: z.string().min(1),
  'health-check': z.boolean().optional(),
  quic: z.boolean().optional(),
  'congestion-controller': z.string().optional(),
})
