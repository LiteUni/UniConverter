import type { z } from 'zod'
import { ClashProxyTrustTunnel } from '../schemas/clash/trusttunnel.ts'
import { SingboxOutboundTrustTunnel } from '../schemas/singbox/trusttunnel.ts'
import { convertDialFields } from './common/dial.ts'
import { convertTls } from './common/tls.ts'

export const TrustTunnelPipeline = ClashProxyTrustTunnel.transform(
  (proxy): z.input<typeof SingboxOutboundTrustTunnel> => ({
    type: 'trusttunnel' as const,
    tag: proxy.name,
    server: proxy.server,
    server_port: proxy.port,
    ...convertDialFields(proxy),
    username: proxy.username,
    password: proxy.password,
    health_check: proxy['health-check'] === true ? true : undefined,
    quic: proxy.quic === true ? true : undefined,
    quic_congestion_control: proxy['congestion-controller'],
    tls: convertTls(proxy),
  }),
).pipe(SingboxOutboundTrustTunnel)
