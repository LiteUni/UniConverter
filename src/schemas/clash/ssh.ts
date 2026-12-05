import { z } from 'zod'
import { ClashProxyBase } from './common/base.ts'

export const ClashProxySSH = ClashProxyBase.extend({
  type: z.literal('ssh'),
  username: z.string(),
  password: z.string().optional(),
  'private-key': z.string().optional(),
  'private-key-passphrase': z.string().optional(),
  'host-key': z.array(z.string()).optional(),
  'host-key-algorithms': z.array(z.string()).optional(),
})
