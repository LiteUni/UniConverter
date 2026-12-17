import { z } from 'zod'
import { SingboxDialFields, SingboxNetworkField } from './common/base.ts'

const SingboxMieruPortBinding = z.object({
  protocol: z.enum(['TCP', 'UDP']),
  port: z.number().optional(),
  portRange: z.string().optional(),
})

export const SingboxOutboundMieru = z.object({
  type: z.literal('mieru'),
  tag: z.string(),
  server: z.string(),
  server_port: z.number().optional(),
  ...SingboxDialFields,
  ...SingboxNetworkField,
  portBindings: z.array(SingboxMieruPortBinding),
  username: z.string(),
  password: z.string(),
  multiplexing: z.string().optional(),
  handshake_mode: z.string().optional(),
})
