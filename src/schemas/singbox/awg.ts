import { z } from 'zod'
import { SingboxDialFields } from './common/base.ts'

export const SingboxEndpointAwg = z.object({
  type: z.literal('awg'),
  tag: z.string(),
  address: z.array(z.string()),
  private_key: z.string(),
  mtu: z.number().optional(),
  awg: z.object({
    jc: z.number().optional(),
    jmin: z.number().optional(),
    jmax: z.number().optional(),
    s1: z.number().optional(),
    s2: z.number().optional(),
    s3: z.number().optional(),
    s4: z.number().optional(),
    h1: z.string().optional(),
    h2: z.string().optional(),
    h3: z.string().optional(),
    h4: z.string().optional(),
    i1: z.string().optional(),
    i2: z.string().optional(),
    i3: z.string().optional(),
    i4: z.string().optional(),
    i5: z.string().optional(),
    header_protection_key: z.string().optional(),
    content_padding_addition: z.string().optional(),
    rekey_after_time: z.string().optional(),
    rekey_timeout: z.string().optional(),
    reject_after_time: z.string().optional(),
    keepalive_timeout: z.string().optional(),
    max_handshake_attempts: z.string().optional(),
    random_trailers: z.boolean().optional(),
    disable_cookies: z.boolean().optional(),
  }),
  peers: z
    .array(
      z.object({
        address: z.string().optional(),
        port: z.number().optional(),
        public_key: z.string(),
        preshared_key: z.string().optional(),
        allowed_ips: z.array(z.string()).optional(),
        persistent_keepalive_interval: z.number().optional(),
        reserved: z.array(z.number()).optional(),
      }),
    )
    .optional(),
  ...SingboxDialFields,
})
