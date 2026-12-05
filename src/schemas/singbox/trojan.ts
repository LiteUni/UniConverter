import { z } from 'zod'
import { SingboxNetworkField } from './common/base.ts'
import { SingboxMultiplex } from './common/multiplex.ts'
import { SingboxOutboundBaseTLS } from './common/tls.ts'
import { SingboxTransport } from './common/transport.ts'

export const SingboxOutboundTrojan = SingboxOutboundBaseTLS.extend({
  ...SingboxNetworkField,
  type: z.literal('trojan'),
  password: z.string(),
  multiplex: SingboxMultiplex.optional(),
  transport: SingboxTransport.optional(),
})
