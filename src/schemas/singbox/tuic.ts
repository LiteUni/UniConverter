import { z } from 'zod'
import { SingboxOutbound, SingboxNetworkField } from './common/base.ts'
import { SingboxTls } from './common/tls.ts'

export const SingboxOutboundTUIC = SingboxOutbound.extend({
  ...SingboxNetworkField,
  type: z.literal('tuic'),
  uuid: z.string(),
  password: z.string().optional(),
  congestion_control: z.enum(['cubic', 'new_reno', 'bbr']).optional(),
  udp_relay_mode: z.enum(['native', 'quic']).optional(),
  udp_over_stream: z.boolean().optional(),
  zero_rtt_handshake: z.boolean().optional(),
  heartbeat: z.string().optional(),
  tls: SingboxTls,
})
