import { z } from 'zod'
import { ClashProxyBaseTLS } from './common/tls.ts'

export const ClashProxyHysteria = ClashProxyBaseTLS.extend({
  type: z.literal('hysteria'),
  'auth-str': z.string().optional(),
  obfs: z.string().optional(),
  protocol: z.enum(['udp', 'wechat-video', 'faketcp']),
  up: z.string(),
  down: z.string(),
})
