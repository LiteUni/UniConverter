import { z } from 'zod'
import { ClashDialFields } from './common/base.ts'

export const ClashProxyDirect = z.object({
  type: z.literal('direct'),
  name: z.string(),
  // mihomo's direct proxy has no server/port.
  ...ClashDialFields,
})
