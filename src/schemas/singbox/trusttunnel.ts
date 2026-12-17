import { z } from 'zod'
import { SingboxOutbound } from './common/base.ts'
import { SingboxTls } from './common/tls.ts'

export const SingboxOutboundTrustTunnel = SingboxOutbound.extend({
  type: z.literal('trusttunnel'),
  username: z.string(),
  password: z.string(),
  health_check: z.boolean().optional(),
  quic: z.boolean().optional(),
  quic_congestion_control: z.string().optional(),
  tls: SingboxTls,
})
