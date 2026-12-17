import { z } from 'zod'
import { ClashDialFields } from './common/base.ts'

export const ClashProxyMieru = z.object({
  type: z.literal('mieru'),
  name: z.string(),
  server: z.string(),
  port: z.number().int().min(1).max(65535).optional(),
  'port-range': z.string().optional(),
  transport: z.string(),
  username: z.string().min(1),
  password: z.string().min(1),
  multiplexing: z.string().optional(),
  'handshake-mode': z.string().optional(),
  'traffic-pattern': z.string().optional(),
  ...ClashDialFields,
})
