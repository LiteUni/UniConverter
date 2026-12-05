import { z } from 'zod'
import { ClashDialFields } from './common/base.ts'

const ClashWireGuardPeer = z.object({
  server: z.string().optional(),
  port: z.number().optional(),
  'public-key': z.string(),
  'pre-shared-key': z.string().optional(),
  'allowed-ips': z.array(z.string()).optional(),
  reserved: z.union([z.array(z.number()), z.string()]).optional(),
})

/**
 * WireGuard. sing-box removed the WireGuard *outbound* in 1.13.0, so this converts to a
 * top-level `endpoints` entry instead.
 */
export const ClashProxyWireGuard = z.object({
  type: z.literal('wireguard'),
  name: z.string(),
  server: z.string().optional(),
  port: z.number().optional(),
  'private-key': z.string(),
  'public-key': z.string().optional(),
  'pre-shared-key': z.string().optional(),
  ip: z.string().optional(),
  ipv6: z.string().optional(),
  mtu: z.number().optional(),
  reserved: z.union([z.array(z.number()), z.string()]).optional(),
  'allowed-ips': z.array(z.string()).optional(),
  'persistent-keepalive': z.number().optional(),
  peers: z.array(ClashWireGuardPeer).optional(),
  ...ClashDialFields,
})
