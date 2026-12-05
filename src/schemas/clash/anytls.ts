import { z } from 'zod'
import { ClashProxyBaseTLS } from './common/tls.ts'

export const ClashProxyAnyTls = ClashProxyBaseTLS.extend({
  type: z.literal('anytls'),
  password: z.string(),
  'idle-session-check-interval': z.number().optional(),
  'idle-session-timeout': z.number().optional(),
  'min-idle-session': z.number().optional(),
})
