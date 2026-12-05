import { z } from 'zod'

/** Multiplex, supported by the Shadowsocks, Trojan, Vmess and VLESS outbounds. */
export const SingboxMultiplex = z.object({
  enabled: z.boolean(),
  protocol: z.enum(['smux', 'yamux', 'h2mux']).optional(),
  max_connections: z.number().optional(),
  min_streams: z.number().optional(),
  max_streams: z.number().optional(),
  padding: z.boolean().optional(),
  brutal: z
    .object({
      enabled: z.boolean(),
      up_mbps: z.number().optional(),
      down_mbps: z.number().optional(),
    })
    .optional(),
})

export type SingboxMultiplexInput = z.infer<typeof SingboxMultiplex>
