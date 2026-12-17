import { isIP } from 'node:net'
import { z } from 'zod'
import { ClashProxyMasque } from '../schemas/clash/masque.ts'
import { SingboxOutboundMasque } from '../schemas/singbox/masque.ts'
import { convertDialFields } from './common/dial.ts'

function stripCidr(address: string | undefined): string | undefined {
  if (address === undefined) {
    return undefined
  }
  const slash = address.indexOf('/')
  return slash === -1 ? address : address.slice(0, slash)
}

function parseTunnelAddresses(
  ip: string | undefined,
  ipv6Address: string | undefined,
  ctx: z.RefinementCtx,
): { ipv4?: string; ipv6?: string } | null {
  const ipv4 = stripCidr(ip)
  if (ipv4 !== undefined && isIP(ipv4) !== 4) {
    ctx.addIssue({ code: 'custom', message: `invalid MASQUE IPv4 address "${ip ?? ''}"` })
    return null
  }
  const ipv6 = stripCidr(ipv6Address)
  if (ipv6 !== undefined && isIP(ipv6) !== 6) {
    ctx.addIssue({ code: 'custom', message: `invalid MASQUE IPv6 address "${ipv6Address ?? ''}"` })
    return null
  }
  if (ipv4 === undefined && ipv6 === undefined) {
    ctx.addIssue({ code: 'custom', message: 'MASQUE requires "ip" or "ipv6"' })
    return null
  }
  return { ipv4, ipv6 }
}

function parseServerEndpoint(
  server: string,
  port: number,
  ctx: z.RefinementCtx,
): { family: 4 | 6; endpoint: string } | null {
  const bareHost = server.startsWith('[') && server.endsWith(']') ? server.slice(1, -1) : server
  const family = isIP(bareHost)
  if (family !== 4 && family !== 6) {
    ctx.addIssue({ code: 'custom', message: 'Hiddify sing-box requires an IP address for MASQUE "server"' })
    return null
  }
  return {
    family,
    endpoint: family === 6 ? `[${bareHost}]:${port.toString()}` : `${bareHost}:${port.toString()}`,
  }
}

export const MasquePipeline = ClashProxyMasque.transform((proxy, ctx): z.input<typeof SingboxOutboundMasque> => {
  if (proxy.network !== undefined && proxy.network !== 'h3' && proxy.network !== 'h2') {
    ctx.addIssue({ code: 'custom', message: `Hiddify sing-box does not support MASQUE network "${proxy.network}"` })
    return z.NEVER
  }

  const addresses = parseTunnelAddresses(proxy.ip, proxy.ipv6, ctx)
  const parsedServer = parseServerEndpoint(proxy.server, proxy.port, ctx)
  if (addresses === null || parsedServer === null) {
    return z.NEVER
  }

  const vhttp = proxy.network === 'h2' ? 'h2' : 'h3'
  const isIPv6 = parsedServer.family === 6

  return {
    type: 'masque' as const,
    tag: proxy.name,
    ...convertDialFields(proxy),
    vhttp,
    use_ipv6: isIPv6 ? true : undefined,
    server_name: proxy.sni,
    mtu: proxy.mtu,
    tls: proxy['skip-cert-verify'] === true ? { insecure: true } : undefined,
    device: {
      private_key: proxy['private-key'],
      endpoint_public_key: proxy['public-key'],
      ipv4: addresses.ipv4,
      ipv6: addresses.ipv6,
      endpoint_v4: isIPv6 ? undefined : parsedServer.endpoint,
      endpoint_v6: isIPv6 ? parsedServer.endpoint : undefined,
      // In h2 mode Hiddify reads endpoint_h2_v4/v6 instead of endpoint_v4/v6
      endpoint_h2_v4: !isIPv6 && vhttp === 'h2' ? parsedServer.endpoint : undefined,
      endpoint_h2_v6: isIPv6 && vhttp === 'h2' ? parsedServer.endpoint : undefined,
    },
  }
}).pipe(SingboxOutboundMasque)
