import { z } from 'zod'
import { ClashProxyBaseTLS } from './common/tls.ts'

export const ClashProxySocks5 = ClashProxyBaseTLS.extend({
  type: z.literal('socks5'),
  username: z.string().optional(),
  password: z.string().optional(),
})
