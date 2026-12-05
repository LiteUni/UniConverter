import { z } from 'zod'
import { SingboxDialFields } from './common/base.ts'

/** OpenVPN client, added as an endpoint in sing-box 1.14.0. Only TLS mode is emitted. */
export const SingboxEndpointOpenVPNClient = z.object({
  type: z.literal('openvpn-client'),
  tag: z.string(),
  server: z.string(),
  server_port: z.number(),
  // On OpenVPN this selects the transport protocol, unlike the `network` of an outbound.
  network: z.enum(['udp', 'tcp']).optional(),
  username: z.string().optional(),
  password: z.string().optional(),
  tls: z.object({
    certificate: z.array(z.string()).optional(),
    client_certificate: z.array(z.string()).optional(),
    client_key: z.array(z.string()).optional(),
    control_wrap: z
      .object({
        type: z.enum(['tls_auth', 'tls_crypt', 'tls_crypt_v2']),
        key: z.array(z.string()).optional(),
        direction: z.enum(['server', 'client']).optional(),
      })
      .optional(),
  }),
  data_ciphers: z.array(z.string()).optional(),
  data_ciphers_fallback: z.string().optional(),
  auth: z.string().optional(),
  compression_lzo: z.string().optional(),
  mtu: z.number().optional(),
  ping_interval: z.string().optional(),
  ping_restart: z.string().optional(),
  handshake_window: z.string().optional(),
  ...SingboxDialFields,
})
