import { z } from 'zod'
import { ClashProxyBase } from './common/base.ts'

export const ClashProxyShadowQuic = ClashProxyBase.extend({
  type: z.literal('shadowquic'),
  username: z.string().min(1),
  password: z.string().min(1),
  sni: z.string().optional(),
  alpn: z.array(z.string()).optional(),
  'udp-over-stream': z.boolean().optional(),
  'zero-rtt': z.boolean().optional(),
  'congestion-controller': z.string().optional(),
})
