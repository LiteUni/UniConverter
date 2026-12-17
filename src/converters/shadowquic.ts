import { z } from 'zod'
import { ClashProxyShadowQuic } from '../schemas/clash/shadowquic.ts'
import { SingboxOutboundShadowQuic } from '../schemas/singbox/shadowquic.ts'
import { convertDialFields, convertNetwork } from './common/dial.ts'

function mapCongestionControl(
  value: string | undefined,
  ctx: z.RefinementCtx,
): 'bbr' | 'cubic' | 'new_reno' | undefined {
  if (value === undefined) {
    return undefined
  }
  if (value === 'reno') {
    return 'new_reno'
  }
  if (value === 'bbr' || value === 'cubic' || value === 'new_reno') {
    return value
  }
  ctx.addIssue({
    code: 'custom',
    message: `Hiddify sing-box does not support shadowquic congestion-controller "${value}"`,
  })
  return z.NEVER
}

export const ShadowQuicPipeline = ClashProxyShadowQuic.transform(
  (proxy, ctx): z.input<typeof SingboxOutboundShadowQuic> => ({
    type: 'shadowquic' as const,
    tag: proxy.name,
    server: proxy.server,
    server_port: proxy.port,
    ...convertDialFields(proxy),
    network: convertNetwork(proxy),
    username: proxy.username,
    password: proxy.password,
    server_name: proxy.sni,
    alpn: proxy.alpn,
    congestion_control: mapCongestionControl(proxy['congestion-controller'], ctx),
    udp_over_stream: proxy['udp-over-stream'] === true ? true : undefined,
    zero_rtt_handshake: proxy['zero-rtt'] === true ? true : undefined,
  }),
).pipe(SingboxOutboundShadowQuic)
