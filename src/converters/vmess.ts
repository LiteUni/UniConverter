import type { SingboxVariant } from '../convert/options.ts'
import type { SingboxTransportInput } from '../schemas/singbox/common/transport.ts'
import { z } from 'zod'
import { ClashProxyVmess } from '../schemas/clash/vmess.ts'
import { SingboxOutboundVmess } from '../schemas/singbox/vmess.ts'
import { convertDialFields, convertNetwork } from './common/dial.ts'
import { convertMultiplex } from './common/multiplex.ts'
import { convertTls } from './common/tls.ts'
import { convertTransport } from './common/transport.ts'

const kcpHeaderMap: Record<string, string | undefined> = {
  '': undefined,
  none: undefined,
  noop: undefined,
  'wechat-video': 'wechat',
  wechat: 'wechat',
  srtp: 'srtp',
  utp: 'utp',
  dtls: 'dtls',
  wireguard: 'wireguard',
  dns: 'dns',
}

type VmessConverterPipeline = z.ZodPipe<
  z.ZodPipe<
    typeof ClashProxyVmess,
    z.ZodTransform<z.input<typeof SingboxOutboundVmess>, z.infer<typeof ClashProxyVmess>>
  >,
  typeof SingboxOutboundVmess
>

export function createVmessPipeline(variant: SingboxVariant): VmessConverterPipeline {
  return ClashProxyVmess.transform((proxy, ctx): z.input<typeof SingboxOutboundVmess> => {
    const isKcp = proxy.network === 'kcp' || proxy['mkcp-opts'] !== undefined
    let transport: SingboxTransportInput | undefined
    let finalmask: z.input<typeof SingboxOutboundVmess>['finalmask']

    if (isKcp) {
      if (variant === 'upstream') {
        ctx.addIssue({
          code: 'custom',
          message: 'sing-box does not support the V2Ray transport "kcp" without --variant hiddify',
        })
        return z.NEVER
      }

      const opts = proxy['mkcp-opts']
      const rawHeader = opts?.header?.toLowerCase()
      let mappedHeader: string | undefined
      if (rawHeader !== undefined) {
        if (!(rawHeader in kcpHeaderMap)) {
          ctx.addIssue({
            code: 'custom',
            message: `Hiddify sing-box does not support mKCP header "${opts?.header ?? ''}"`,
          })
          return z.NEVER
        }
        mappedHeader = kcpHeaderMap[rawHeader]
      }

      transport = {
        type: 'kcp',
        mtu: opts?.mtu,
        tti: opts?.tti,
        uplink_capacity: opts?.['uplink-capacity'],
        downlink_capacity: opts?.['downlink-capacity'],
        max_sending_window: opts?.['write-buffer'],
      }

      // Security mask goes first because Xray NewFinalMask reverses the list so the header mask wraps the UDP socket outermost
      const udpMasks: NonNullable<typeof finalmask>['udp'] = [
        opts?.seed !== undefined && opts.seed !== ''
          ? { type: 'mkcp-legacy', settings: { value: opts.seed } }
          : { type: 'mkcp-legacy' },
      ]
      if (mappedHeader !== undefined) {
        udpMasks.push({ type: 'mkcp-legacy', settings: { header: mappedHeader } })
      }
      finalmask = { udp: udpMasks }
    } else {
      transport = convertTransport(proxy)
    }

    return {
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
      transport,
      finalmask,
      multiplex: convertMultiplex(proxy.smux),
      tls: proxy.tls === true ? convertTls(proxy) : undefined,
    }
  }).pipe(SingboxOutboundVmess)
}

export const VmessPipeline = createVmessPipeline('upstream')
