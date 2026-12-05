import { z } from 'zod'
import { SingboxOutbound, SingboxNetworkField } from './common/base.ts'

export const SingboxOutboundSocks = SingboxOutbound.extend({
  ...SingboxNetworkField,
  type: z.literal('socks'),
  username: z.string().optional(),
  password: z.string().optional(),
})
