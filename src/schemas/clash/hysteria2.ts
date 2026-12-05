import { z } from 'zod'
import { ClashProxyBaseTLS } from './common/tls.ts'

export const ClashProxyHysteria2 = ClashProxyBaseTLS.extend({
  type: z.literal('hysteria2'),
  password: z.string(),
  up: z.string().optional(),
  down: z.string().optional(),
  obfs: z.string().optional(),
  'obfs-password': z.string().optional(),
  ports: z.string().optional(),
  'hop-interval': z.string().optional(),
})
