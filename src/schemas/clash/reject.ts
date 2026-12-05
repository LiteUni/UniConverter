import { z } from 'zod'
import { ClashDialFields } from './common/base.ts'

/** Rejects connections. Maps onto sing-box's `block` outbound, which takes no fields. */
export const ClashProxyReject = z.object({
  type: z.literal('reject'),
  name: z.string(),
  ...ClashDialFields,
})
