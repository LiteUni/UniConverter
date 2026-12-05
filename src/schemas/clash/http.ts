import { z } from 'zod'
import { ClashProxyBaseTLS } from './common/tls.ts'

export const ClashProxyHttp = ClashProxyBaseTLS.extend({
  type: z.literal('http'),
  username: z.string().optional(),
  password: z.string().optional(),
})
