import { z } from 'zod'
import { ClashProxyBase } from './common/base.ts'
import { ClashSmux } from './common/multiplex.ts'

export const ClashProxyShadowsocks = ClashProxyBase.extend({
  type: z.literal('ss'),
  cipher: z.enum([
    // Temporary workaround
    '2022-blake3-aes-128-gcm',
    '2022-blake3-aes-256-gcm',
    '2022-blake3-chacha20-poly1305',
    'aes-128-gcm',
    'aes-192-gcm',
    'aes-256-gcm',
    'aes-128-cfb',
    'aes-192-cfb',
    'aes-256-cfb',
    'aes-128-ctr',
    'aes-192-ctr',
    'aes-256-ctr',
    'rc4-md5',
    'chacha20-ietf',
    'xchacha20',
    'chacha20-ietf-poly1305',
    'xchacha20-ietf-poly1305',
  ]),
  password: z.string(),
  smux: ClashSmux.optional(),
  'client-fingerprint': z.string().optional(),
  plugin: z.enum(['obfs', 'v2ray-plugin', 'shadow-tls']).optional(),
  'plugin-opts': z
    .object({
      mode: z.enum(['http', 'tls', 'websocket']).optional(),
      tls: z.boolean().optional(),
      host: z.string().optional(),
      path: z.string().optional(),
      mux: z.boolean().optional(),
      // shadow-tls only
      password: z.string().optional(),
      version: z.coerce.number().optional(),
    })
    .optional(),
  'udp-over-tcp': z.boolean().optional(),
  'udp-over-tcp-version': z.union([z.literal(1), z.literal(2)]).optional(),
})
