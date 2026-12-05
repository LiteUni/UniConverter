import { z } from 'zod'
import { SingboxDialFields } from './common/base.ts'

export const SingboxOutboundDirect = z.object({
  type: z.literal('direct'),
  tag: z.string(),
  ...SingboxDialFields,
})
