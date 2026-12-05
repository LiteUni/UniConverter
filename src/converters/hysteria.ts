import { z } from 'zod'
import { ClashProxyHysteria } from '../schemas/clash/hysteria.ts'
import { SingboxOutboundHysteria } from '../schemas/singbox/hysteria.ts'
import { convertDialFields, convertNetwork } from './common/dial.ts'
import { convertTls } from './common/tls.ts'

export const HysteriaPipeline = ClashProxyHysteria.transform((proxy, ctx): z.input<typeof SingboxOutboundHysteria> => {
  if (proxy.protocol !== 'udp') {
    // Reported as a parse issue rather than thrown, so the orchestrator skips just this
    // proxy instead of aborting the whole conversion.
    ctx.addIssue({
      code: 'custom',
      message: `sing-box does not support the Hysteria protocol "${proxy.protocol}"`,
    })
    return z.NEVER
  }

  return {
    type: 'hysteria' as const,
    tag: proxy.name,
    server: proxy.server,
    server_port: proxy.port,
    ...convertDialFields(proxy),
    network: convertNetwork(proxy),
    up: proxy.up,
    down: proxy.down,
    obfs: proxy.obfs,
    auth_str: proxy['auth-str'],
    tls: convertTls(proxy),
  }
}).pipe(SingboxOutboundHysteria)
