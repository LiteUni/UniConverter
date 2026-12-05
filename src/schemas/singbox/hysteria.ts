import { z } from 'zod'
import { SingboxNetworkField } from './common/base.ts'
import { SingboxOutboundBaseTLS, SingboxTls } from './common/tls.ts'

export const SingboxOutboundHysteria = SingboxOutboundBaseTLS.extend({
  ...SingboxNetworkField,
  type: z.literal('hysteria'),
  up: z.string(),
  down: z.string(),
  obfs: z.string().optional(),
  auth_str: z.string().optional(),
  tls: SingboxTls,
})
