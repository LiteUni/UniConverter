import { z } from 'zod'
import { ClashDialFields } from './common/base.ts'

/**
 * OpenVPN. mihomo always speaks TLS mode, and its `ca`/`cert`/`key`/`tls-*` fields carry
 * inline PEM copied out of an `.ovpn` file rather than paths.
 */
export const ClashProxyOpenVPN = z.object({
  type: z.literal('openvpn'),
  name: z.string(),
  server: z.string(),
  port: z.number().optional(),
  proto: z.enum(['udp', 'tcp']).optional(),
  username: z.string().optional(),
  password: z.string().optional(),
  ca: z.string().optional(),
  cert: z.string().optional(),
  key: z.string().optional(),
  'tls-auth': z.string().optional(),
  'tls-crypt': z.string().optional(),
  'tls-crypt-v2': z.string().optional(),
  'key-direction': z.string().optional(),
  cipher: z.string().optional(),
  'data-ciphers': z.array(z.string()).optional(),
  'data-ciphers-fallback': z.string().optional(),
  auth: z.string().optional(),
  'comp-lzo': z.string().optional(),
  dev: z.string().optional(),
  mtu: z.number().optional(),
  ping: z.number().optional(),
  'ping-restart': z.number().optional(),
  'handshake-timeout': z.number().optional(),
  ...ClashDialFields,
})
