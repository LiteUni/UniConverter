import { z } from 'zod'
import { SingboxDialFields } from './common/base.ts'

/**
 * WireGuard moved out of `outbounds` into the top-level `endpoints` section:
 * the outbound was deprecated in sing-box 1.11.0 and removed in 1.13.0.
 */
export const SingboxEndpointWireGuard = z.object({
  type: z.literal('wireguard'),
  tag: z.string(),
  system: z.boolean().optional(),
  name: z.string().optional(),
  mtu: z.number().optional(),
  address: z.array(z.string()),
  private_key: z.string(),
  listen_port: z.number().optional(),
  peers: z
    .array(
      z.object({
        address: z.string().optional(),
        port: z.number().optional(),
        public_key: z.string(),
        pre_shared_key: z.string().optional(),
        allowed_ips: z.array(z.string()).optional(),
        persistent_keepalive_interval: z.number().optional(),
        reserved: z.array(z.number()).optional(),
      }),
    )
    .optional(),
  udp_timeout: z.string().optional(),
  workers: z.number().optional(),
  ...SingboxDialFields,
})
