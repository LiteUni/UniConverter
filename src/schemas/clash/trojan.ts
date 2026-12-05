import { z } from 'zod'
import { ClashProxyBaseTransport } from './common/transport.ts'

export const ClashProxyTrojan = ClashProxyBaseTransport.extend({
  type: z.literal('trojan'),
  password: z.string(),
})
