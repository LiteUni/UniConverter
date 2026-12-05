import { z } from 'zod'
import { ClashProxyBaseTLS } from './common/tls.ts'

export const ClashProxyTUIC = ClashProxyBaseTLS.extend({
  type: z.literal('tuic'),
  uuid: z.string(),
  password: z.string().optional(),
  'heartbeat-interval': z.number().optional(),
  'reduce-rtt': z.boolean().optional(),
  'udp-relay-mode': z.enum(['native', 'quic']).optional(),
  'congestion-controller': z.enum(['cubic', 'new_reno', 'bbr']).optional(),
  'udp-over-stream': z.boolean().optional(),
})
