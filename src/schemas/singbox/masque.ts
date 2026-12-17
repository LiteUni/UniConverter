import { z } from 'zod'
import { SingboxDialFields } from './common/base.ts'

export const SingboxOutboundMasque = z.object({
  type: z.literal('masque'),
  tag: z.string(),
  ...SingboxDialFields,
  vhttp: z.enum(['h3', 'h2', 'auto']).optional(),
  use_ipv6: z.boolean().optional(),
  server_name: z.string().optional(),
  mtu: z.number().optional(),
  tls: z.object({ insecure: z.boolean().optional() }).optional(),
  device: z.object({
    private_key: z.string(),
    endpoint_public_key: z.string().optional(),
    ipv4: z.string().optional(),
    ipv6: z.string().optional(),
    endpoint_v4: z.string().optional(),
    endpoint_v6: z.string().optional(),
    endpoint_h2_v4: z.string().optional(),
    endpoint_h2_v6: z.string().optional(),
  }),
})
