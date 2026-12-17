import { z } from 'zod'
import { SingboxNetworkField } from './common/base.ts'
import { SingboxMultiplex } from './common/multiplex.ts'
import { SingboxOutboundBaseTLS } from './common/tls.ts'
import { SingboxTransport } from './common/transport.ts'

export const SingboxOutboundVLESS = SingboxOutboundBaseTLS.extend({
  ...SingboxNetworkField,
  type: z.literal('vless'),
  uuid: z.string(),
  flow: z.string().optional(),
  encryption: z.string().optional(),
  packet_encoding: z.enum(['packetaddr', 'xudp']).optional(),
  multiplex: SingboxMultiplex.optional(),
  transport: SingboxTransport.optional(),
})
