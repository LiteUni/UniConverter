import { z } from 'zod'
import { ClashProxyMieru } from '../schemas/clash/mieru.ts'
import { SingboxOutboundMieru } from '../schemas/singbox/mieru.ts'
import { convertDialFields, convertNetwork } from './common/dial.ts'

const portRangePattern = /^(\d+)-(\d+)$/

const acceptedMultiplexing = new Set([
  'DEFAULT',
  'MULTIPLEXING_DEFAULT',
  'LOW',
  'MULTIPLEXING_LOW',
  'MEDIUM',
  'MULTIPLEXING_MEDIUM',
  'MIDDLE',
  'MULTIPLEXING_MIDDLE',
  'HIGH',
  'MULTIPLEXING_HIGH',
])

const acceptedHandshakeModes = new Set([
  'DEFAULT',
  'HANDSHAKE_DEFAULT',
  'STANDARD',
  'HANDSHAKE_STANDARD',
  'NO_WAIT',
  'NOWAIT',
  'HANDSHAKE_NO_WAIT',
])

function validPortRange(portRange: string): boolean {
  const match = portRangePattern.exec(portRange)
  if (match === null) {
    return false
  }
  const begin = Number(match[1])
  const end = Number(match[2])
  return begin >= 1 && end <= 65535 && begin <= end
}

export const MieruPipeline = ClashProxyMieru.transform((proxy, ctx): z.input<typeof SingboxOutboundMieru> => {
  const portRange = proxy['port-range']
  const hasPort = proxy.port !== undefined
  const hasPortRange = portRange !== undefined
  if (hasPort === hasPortRange) {
    ctx.addIssue({ code: 'custom', message: 'mieru requires exactly one of "port" or "port-range"' })
    return z.NEVER
  }
  if (portRange !== undefined && !validPortRange(portRange)) {
    ctx.addIssue({ code: 'custom', message: `invalid mieru port-range "${portRange}"` })
    return z.NEVER
  }

  const protocol = proxy.transport.toUpperCase()
  if (protocol !== 'TCP' && protocol !== 'UDP') {
    ctx.addIssue({ code: 'custom', message: `mieru transport must be TCP or UDP, got "${proxy.transport}"` })
    return z.NEVER
  }

  const multiplexing = proxy.multiplexing === '' ? undefined : proxy.multiplexing
  if (multiplexing !== undefined && !acceptedMultiplexing.has(multiplexing.toUpperCase())) {
    ctx.addIssue({ code: 'custom', message: `Hiddify sing-box does not support mieru multiplexing "${multiplexing}"` })
    return z.NEVER
  }

  const handshakeMode = proxy['handshake-mode'] === '' ? undefined : proxy['handshake-mode']
  if (handshakeMode !== undefined && !acceptedHandshakeModes.has(handshakeMode.toUpperCase())) {
    ctx.addIssue({
      code: 'custom',
      message: `Hiddify sing-box does not support mieru handshake-mode "${handshakeMode}"`,
    })
    return z.NEVER
  }

  return {
    type: 'mieru' as const,
    tag: proxy.name,
    server: proxy.server,
    ...convertDialFields(proxy),
    network: convertNetwork(proxy),
    portBindings: [{ protocol, port: proxy.port, portRange }],
    username: proxy.username,
    password: proxy.password,
    multiplexing,
    handshake_mode: handshakeMode,
  }
}).pipe(SingboxOutboundMieru)
