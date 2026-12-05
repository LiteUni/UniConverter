import { z } from 'zod'
import { SingboxNetworkField } from './common/base.ts'
import { SingboxOutboundBaseTLS } from './common/tls.ts'

export const SingboxOutboundHysteria2 = SingboxOutboundBaseTLS.extend({
  ...SingboxNetworkField,
  type: z.literal('hysteria2'),
  /** Ranges only, written `start:end`; sing-box rejects a bare port number. */
  server_ports: z.array(z.string()).optional(),
  hop_interval: z.string().optional(),
  up_mbps: z.number().optional(),
  down_mbps: z.number().optional(),
  password: z.string().optional(),
  obfs: z
    .object({
      type: z.string(),
      password: z.string(),
    })
    .optional(),
})
