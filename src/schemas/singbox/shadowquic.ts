import { z } from 'zod'
import { SingboxNetworkField, SingboxOutbound } from './common/base.ts'

export const SingboxOutboundShadowQuic = SingboxOutbound.extend({
  ...SingboxNetworkField,
  type: z.literal('shadowquic'),
  username: z.string(),
  password: z.string(),
  server_name: z.string().optional(),
  alpn: z.array(z.string()).optional(),
  congestion_control: z.enum(['bbr', 'cubic', 'new_reno']).optional(),
  udp_over_stream: z.boolean().optional(),
  zero_rtt_handshake: z.boolean().optional(),
})
