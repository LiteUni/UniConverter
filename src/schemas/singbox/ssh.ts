import { z } from 'zod'
import { SingboxOutbound } from './common/base.ts'

export const SingboxOutboundSSH = SingboxOutbound.extend({
  type: z.literal('ssh'),
  user: z.string(),
  password: z.string().optional(),
  private_key: z.string().optional(),
  private_key_path: z.string().optional(),
  private_key_passphrase: z.string().optional(),
  host_key: z.array(z.string()).optional(),
  host_key_algorithms: z.array(z.string()).optional(),
  client_version: z.string().optional(),
})
