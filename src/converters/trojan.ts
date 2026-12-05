import type { z } from 'zod'
import { ClashProxyTrojan } from '../schemas/clash/trojan.ts'
import { SingboxOutboundTrojan } from '../schemas/singbox/trojan.ts'
import { convertDialFields, convertNetwork } from './common/dial.ts'
import { convertMultiplex } from './common/multiplex.ts'
import { convertTls } from './common/tls.ts'
import { convertTransport } from './common/transport.ts'

export const TrojanPipeline = ClashProxyTrojan.transform((proxy): z.input<typeof SingboxOutboundTrojan> => ({
  type: 'trojan' as const,
  tag: proxy.name,
  server: proxy.server,
  server_port: proxy.port,
  ...convertDialFields(proxy),
  network: convertNetwork(proxy),
  password: proxy.password,
  // sing-box's Trojan outbound accepts a transport; this used to be dropped, which
  // silently produced an unusable config for Trojan over WebSocket/gRPC.
  transport: convertTransport(proxy),
  multiplex: convertMultiplex(proxy.smux),
  tls: convertTls(proxy),
})).pipe(SingboxOutboundTrojan)
