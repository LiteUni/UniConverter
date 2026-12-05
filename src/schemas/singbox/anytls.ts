import { z } from 'zod'
import { SingboxOutboundBaseTLS, SingboxTls } from './common/tls.ts'

export const SingboxOutboundAnyTls = SingboxOutboundBaseTLS.extend({
  type: z.literal('anytls'),
  password: z.string(),
  idle_session_check_interval: z.string().optional(),
  idle_session_timeout: z.string().optional(),
  min_idle_session: z.number().optional(),
  tls: SingboxTls,
})
