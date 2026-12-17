import { z } from 'zod'
import { SingboxNetworkField } from './common/base.ts'
import { SingboxMultiplex } from './common/multiplex.ts'
import { SingboxOutboundBaseTLS } from './common/tls.ts'
import { SingboxTransport } from './common/transport.ts'

export const SingboxOutboundVmess = SingboxOutboundBaseTLS.extend({
  ...SingboxNetworkField,
  type: z.literal('vmess'),
  uuid: z.string(),
  security: z.enum(['auto', 'none', 'zero', 'aes-128-gcm', 'chacha20-poly1305']).optional(),
  alter_id: z.number().optional(),
  global_padding: z.boolean().optional(),
  authenticated_length: z.boolean().optional(),
  packet_encoding: z.enum(['packetaddr', 'xudp']).optional(),
  multiplex: SingboxMultiplex.optional(),
  transport: SingboxTransport.optional(),
  finalmask: z
    .object({
      udp: z.array(
        z.object({
          type: z.literal('mkcp-legacy'),
          settings: z
            .object({
              header: z.string().optional(),
              value: z.string().optional(),
            })
            .optional(),
        }),
      ),
    })
    .optional(),
})
