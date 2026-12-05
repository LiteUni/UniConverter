import { z } from 'zod'
import { ClashSmux } from './multiplex.ts'
import { ClashProxyBaseTLS } from './tls.ts'

/**
 * The V2Ray transport blocks. Shared by Vmess/VLESS *and* Trojan; sing-box's Trojan
 * outbound accepts a `transport` too, which this converter used to drop entirely
 */
export const ClashProxyBaseTransport = ClashProxyBaseTLS.extend({
  network: z.enum(['ws', 'h2', 'http', 'grpc', 'tcp']).optional(),
  smux: ClashSmux.optional(),
  'ws-opts': z
    .object({
      path: z.string().optional(),
      headers: z.record(z.string(), z.string()).optional(),
      'max-early-data': z.number().optional(),
      'early-data-header-name': z.string().optional(),
      'v2ray-http-upgrade': z.boolean().optional(),
      'v2ray-http-upgrade-fast-open': z.boolean().optional(),
    })
    .optional(),
  'h2-opts': z
    .object({
      host: z.array(z.string()).optional(),
      path: z.string().optional(),
    })
    .optional(),
  'http-opts': z
    .object({
      method: z.string().optional(),
      path: z.array(z.string()).optional(),
      headers: z.record(z.string(), z.array(z.string())).optional(),
    })
    .optional(),
  'grpc-opts': z
    .object({
      'grpc-service-name': z.string().optional(),
    })
    .optional(),
})

export const ClashProxyBaseVmessOrVLESS = ClashProxyBaseTransport.extend({
  uuid: z.string(),
  'packet-encoding': z.enum(['packetaddr', 'xudp']).optional(),
})

export type ClashProxyBaseTransportInput = z.infer<typeof ClashProxyBaseTransport>
