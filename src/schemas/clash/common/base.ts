import { z } from 'zod'

/**
 * Dial options mihomo accepts on every proxy. They map onto sing-box's shared
 * "Dial Fields", which likewise apply to every outbound.
 */
export const ClashDialFields = {
  udp: z.boolean().optional(),
  'ip-version': z.enum(['dual', 'ipv4', 'ipv6', 'ipv4-prefer', 'ipv6-prefer']).optional(),
  tfo: z.boolean().optional(),
  mptcp: z.boolean().optional(),
  'interface-name': z.string().optional(),
  'routing-mark': z.number().optional(),
  'dialer-proxy': z.string().optional(),
}

/** Fields shared by every Clash proxy, regardless of protocol. */
export const ClashProxyBase = z.object({
  name: z.string(),
  server: z.string(),
  port: z.number(),
  ...ClashDialFields,
})
