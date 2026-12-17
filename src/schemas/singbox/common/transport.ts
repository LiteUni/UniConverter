import { z } from 'zod'
import { SingboxTls } from './tls.ts'

const singboxXhttpRange = z.union([z.string(), z.number()])

const xmuxSchema = z.object({
  max_concurrency: singboxXhttpRange.optional(),
  max_connections: singboxXhttpRange.optional(),
  c_max_reuse_times: singboxXhttpRange.optional(),
  h_max_request_times: singboxXhttpRange.optional(),
  h_max_reusable_secs: singboxXhttpRange.optional(),
  h_keep_alive_period: z.number().int().optional(),
})

const SingboxTransportGrpc = z.object({
  type: z.literal('grpc'),
  service_name: z.string().optional(),
})

const SingboxTransportHttpBase = z.object({
  host: z.array(z.string()).optional(),
  path: z.string().optional(),
  method: z.string().optional(),
  headers: z.record(z.string(), z.string()).optional(),
})

const SingboxTransportHttp = SingboxTransportHttpBase.extend({
  type: z.literal('http'),
})

const SingboxTransportHttpUpgrade = SingboxTransportHttpBase.extend({
  type: z.literal('httpupgrade'),
})

const SingboxTransportWebSocket = SingboxTransportHttpBase.extend({
  type: z.literal('ws'),
  max_early_data: z.number().optional(),
  early_data_header_name: z.string().optional(),
})

const SingboxTransportXhttp = z.object({
  type: z.literal('xhttp'),
  mode: z.enum(['auto', 'packet-up', 'stream-up', 'stream-one']).optional(),
  host: z.string().optional(),
  path: z.string().optional(),
  headers: z.record(z.string(), z.string()).optional(),
  no_grpc_header: z.boolean().optional(),
  x_padding_bytes: singboxXhttpRange.optional(),
  x_padding_obfs_mode: z.boolean().optional(),
  x_padding_key: z.string().optional(),
  x_padding_header: z.string().optional(),
  x_padding_placement: z.string().optional(),
  x_padding_method: z.string().optional(),
  uplink_http_method: z.string().optional(),
  session_placement: z.string().optional(),
  session_key: z.string().optional(),
  seq_placement: z.string().optional(),
  seq_key: z.string().optional(),
  uplink_data_placement: z.string().optional(),
  uplink_data_key: z.string().optional(),
  uplink_chunk_size: z.number().int().positive().optional(),
  sc_max_each_post_bytes: singboxXhttpRange.optional(),
  sc_min_posts_interval_ms: singboxXhttpRange.optional(),
  xmux: xmuxSchema.optional(),
  download: z
    .object({
      server: z.string(),
      server_port: z.number(),
      host: z.string().optional(),
      path: z.string().optional(),
      headers: z.record(z.string(), z.string()).optional(),
      xmux: xmuxSchema.optional(),
      tls: SingboxTls.optional(),
    })
    .optional(),
})

const SingboxTransportKcp = z.object({
  type: z.literal('kcp'),
  mtu: z.number().int().positive().optional(),
  tti: z.number().int().positive().optional(),
  uplink_capacity: z.number().int().positive().optional(),
  downlink_capacity: z.number().int().positive().optional(),
  max_sending_window: z.number().int().positive().optional(),
})

export const SingboxTransport = z.discriminatedUnion('type', [
  SingboxTransportGrpc,
  SingboxTransportHttp,
  SingboxTransportHttpUpgrade,
  SingboxTransportWebSocket,
  SingboxTransportXhttp,
  SingboxTransportKcp,
])

export type SingboxTransportInput = z.infer<typeof SingboxTransport>
