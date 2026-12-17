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

const wireGuardStringOrNumber = z.union([z.string(), z.number()])

const ClashAmneziaWgOption = z.object({
  jc: z.number().int().optional(),
  jmin: z.number().int().optional(),
  jmax: z.number().int().optional(),
  s1: z.number().int().optional(),
  s2: z.number().int().optional(),
  s3: z.number().int().optional(),
  s4: z.number().int().optional(),
  h1: wireGuardStringOrNumber.optional(),
  h2: wireGuardStringOrNumber.optional(),
  h3: wireGuardStringOrNumber.optional(),
  h4: wireGuardStringOrNumber.optional(),
  i1: z.string().optional(),
  i2: z.string().optional(),
  i3: z.string().optional(),
  i4: z.string().optional(),
  i5: z.string().optional(),
  'header-protection-key': z.string().optional(),
  'content-padding-addition': wireGuardStringOrNumber.optional(),
  'rekey-after-time': wireGuardStringOrNumber.optional(),
  'rekey-timeout': wireGuardStringOrNumber.optional(),
  'reject-after-time': wireGuardStringOrNumber.optional(),
  'keepalive-timeout': wireGuardStringOrNumber.optional(),
  'max-handshake-attempts': wireGuardStringOrNumber.optional(),
  'random-trailers': z.boolean().optional(),
  'disable-cookies': z.boolean().optional(),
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
  'amnezia-wg-option': ClashAmneziaWgOption.optional(),
  peers: z.array(ClashWireGuardPeer).optional(),
  ...ClashDialFields,
})
