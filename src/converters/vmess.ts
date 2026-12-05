import type { z } from 'zod'
import { ClashProxyVmess } from '../schemas/clash/vmess.ts'
import { SingboxOutboundVmess } from '../schemas/singbox/vmess.ts'
import { convertDialFields, convertNetwork } from './common/dial.ts'
import { convertMultiplex } from './common/multiplex.ts'
import { convertTls } from './common/tls.ts'
import { convertTransport } from './common/transport.ts'

export const VmessPipeline = ClashProxyVmess.transform((proxy): z.input<typeof SingboxOutboundVmess> => ({
  type: 'vmess' as const,
  tag: proxy.name,
  server: proxy.server,
  server_port: proxy.port,
  ...convertDialFields(proxy),
  network: convertNetwork(proxy),
  uuid: proxy.uuid,
  security: proxy.cipher,
  alter_id: proxy.alterId,
  global_padding: proxy['global-padding'],
  authenticated_length: proxy['authenticated-length'],
  packet_encoding: proxy['packet-encoding'],
  transport: convertTransport(proxy),
  multiplex: convertMultiplex(proxy.smux),
  tls: proxy.tls === true ? convertTls(proxy) : undefined,
})).pipe(SingboxOutboundVmess)
