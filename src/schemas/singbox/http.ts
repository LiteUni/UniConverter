import { z } from 'zod'
import { SingboxOutboundBaseTLS } from './common/tls.ts'

export const SingboxOutboundHttp = SingboxOutboundBaseTLS.extend({
  type: z.literal('http'),
  username: z.string().optional(),
  password: z.string().optional(),
})
