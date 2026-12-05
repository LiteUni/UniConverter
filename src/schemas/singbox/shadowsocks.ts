import { z } from 'zod'
import { SingboxDialFields, SingboxNetworkField } from './common/base.ts'
import { SingboxMultiplex } from './common/multiplex.ts'

export const SingboxOutboundShadowsocks = z.object({
  type: z.literal('shadowsocks'),
  tag: z.string(),
  // Optional because a Shadowsocks outbound sitting behind ShadowTLS omits them: the
  // ShadowTLS outbound owns the server address and this one reaches it through `detour`.
  server: z.string().optional(),
  server_port: z.number().optional(),
  ...SingboxDialFields,
  ...SingboxNetworkField,
  method: z.enum([
    '2022-blake3-aes-128-gcm',
    '2022-blake3-aes-256-gcm',
    '2022-blake3-chacha20-poly1305',
    'none',
    'aes-128-gcm',
    'aes-192-gcm',
    'aes-256-gcm',
    'chacha20-ietf-poly1305',
    'xchacha20-ietf-poly1305',
    'aes-128-ctr',
    'aes-192-ctr',
    'aes-256-ctr',
    'aes-128-cfb',
    'aes-192-cfb',
    'aes-256-cfb',
    'rc4-md5',
    'chacha20-ietf',
    'xchacha20',
  ]),
  password: z.string(),
  plugin: z.string().optional(),
  plugin_opts: z.string().optional(),
  multiplex: SingboxMultiplex.optional(),
  udp_over_tcp: z
    .object({
      enabled: z.boolean(),
      version: z.union([z.literal(1), z.literal(2)]).optional(),
    })
    .optional(),
})
