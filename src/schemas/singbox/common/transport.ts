import { z } from 'zod'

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

export const SingboxTransport = z.discriminatedUnion('type', [
  SingboxTransportGrpc,
  SingboxTransportHttp,
  SingboxTransportHttpUpgrade,
  SingboxTransportWebSocket,
])

export type SingboxTransportInput = z.infer<typeof SingboxTransport>
