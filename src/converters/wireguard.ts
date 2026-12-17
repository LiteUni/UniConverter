import type { SingboxVariant } from '../convert/options.ts'
import { Buffer } from 'node:buffer'
import { z } from 'zod'
import { omitUndefined } from '../object.ts'
import { ClashProxyWireGuard } from '../schemas/clash/wireguard.ts'
import { SingboxEndpointAwg } from '../schemas/singbox/awg.ts'
import { SingboxEndpointWireGuard } from '../schemas/singbox/wireguard.ts'
import { convertDialFields } from './common/dial.ts'

type WireGuardProxy = z.infer<typeof ClashProxyWireGuard>
type WireGuardEndpoint = z.input<typeof SingboxEndpointWireGuard>
type AwgEndpoint = z.input<typeof SingboxEndpointAwg>
type WireGuardPeer = NonNullable<WireGuardEndpoint['peers']>[number]
type AwgPeer = NonNullable<AwgEndpoint['peers']>[number]
type AwgOptionsInput = AwgEndpoint['awg']

const SingboxWireGuardOrAwg = z.discriminatedUnion('type', [SingboxEndpointWireGuard, SingboxEndpointAwg])

/** Routing everything through the tunnel is mihomo's effective default. */
const DEFAULT_ALLOWED_IPS = ['0.0.0.0/0', '::/0']

/** sing-box wants CIDR; mihomo often gives a bare address. */
function toPrefix(address: string, bits: string): string {
  return address.includes('/') ? address : `${address}/${bits}`
}

/** mihomo accepts `reserved` either as three bytes or as a base64 string. */
function toReserved(reserved: number[] | string | undefined): number[] | undefined {
  if (reserved === undefined) {
    return undefined
  }
  if (Array.isArray(reserved)) {
    return reserved
  }
  const bytes = [...Buffer.from(reserved, 'base64')]
  return bytes.length === 0 ? undefined : bytes
}

function buildPeers(proxy: WireGuardProxy): WireGuardPeer[] {
  if (proxy.peers !== undefined && proxy.peers.length > 0) {
    return proxy.peers.map(peer => ({
      address: peer.server,
      port: peer.port,
      public_key: peer['public-key'],
      pre_shared_key: peer['pre-shared-key'],
      allowed_ips: peer['allowed-ips'] ?? DEFAULT_ALLOWED_IPS,
      reserved: toReserved(peer.reserved),
    }))
  }

  // Single-peer form: the peer fields sit at the top level.
  if (proxy['public-key'] === undefined) {
    return []
  }
  return [
    {
      address: proxy.server,
      port: proxy.port,
      public_key: proxy['public-key'],
      pre_shared_key: proxy['pre-shared-key'],
      allowed_ips: proxy['allowed-ips'] ?? DEFAULT_ALLOWED_IPS,
      persistent_keepalive_interval: proxy['persistent-keepalive'],
      reserved: toReserved(proxy.reserved),
    },
  ]
}

function toAwgPeers(peers: WireGuardPeer[]): AwgPeer[] {
  return peers.map(({ pre_shared_key: presharedKey, ...rest }) => ({
    ...rest,
    preshared_key: presharedKey,
  }))
}

function nonZeroInt(value: number | undefined): number | undefined {
  return value !== undefined && value !== 0 ? value : undefined
}

function nonEmptyString(value: string | undefined): string | undefined {
  return value !== undefined && value !== '' ? value : undefined
}

function nonEmptyRange(value: string | number | undefined): string | undefined {
  return value === undefined || value === '' || value === 0 ? undefined : value.toString()
}

function buildAwg(option: WireGuardProxy['amnezia-wg-option']): AwgOptionsInput | undefined {
  if (option === undefined) {
    return undefined
  }
  const awg = omitUndefined({
    jc: nonZeroInt(option.jc),
    jmin: nonZeroInt(option.jmin),
    jmax: nonZeroInt(option.jmax),
    s1: nonZeroInt(option.s1),
    s2: nonZeroInt(option.s2),
    s3: nonZeroInt(option.s3),
    s4: nonZeroInt(option.s4),
    h1: nonEmptyRange(option.h1),
    h2: nonEmptyRange(option.h2),
    h3: nonEmptyRange(option.h3),
    h4: nonEmptyRange(option.h4),
    i1: nonEmptyString(option.i1),
    i2: nonEmptyString(option.i2),
    i3: nonEmptyString(option.i3),
    i4: nonEmptyString(option.i4),
    i5: nonEmptyString(option.i5),
    header_protection_key: nonEmptyString(option['header-protection-key']),
    content_padding_addition: nonEmptyRange(option['content-padding-addition']),
    rekey_after_time: nonEmptyRange(option['rekey-after-time']),
    rekey_timeout: nonEmptyRange(option['rekey-timeout']),
    reject_after_time: nonEmptyRange(option['reject-after-time']),
    keepalive_timeout: nonEmptyRange(option['keepalive-timeout']),
    max_handshake_attempts: nonEmptyRange(option['max-handshake-attempts']),
    random_trailers: option['random-trailers'] === true ? true : undefined,
    disable_cookies: option['disable-cookies'] === true ? true : undefined,
  })
  return Object.keys(awg).length > 0 ? awg : undefined
}

type WireGuardConverterPipeline = z.ZodPipe<
  z.ZodPipe<typeof ClashProxyWireGuard, z.ZodTransform<WireGuardEndpoint | AwgEndpoint, WireGuardProxy>>,
  typeof SingboxWireGuardOrAwg
>

/**
 * WireGuard converts to a top-level `endpoints` entry, not an outbound: sing-box
 * deprecated the WireGuard outbound in 1.11.0 and removed it in 1.13.0.
 */
export function createWireGuardPipeline(variant: SingboxVariant): WireGuardConverterPipeline {
  return ClashProxyWireGuard.transform((proxy, ctx): WireGuardEndpoint | AwgEndpoint => {
    const address = [
      proxy.ip === undefined ? undefined : toPrefix(proxy.ip, '32'),
      proxy.ipv6 === undefined ? undefined : toPrefix(proxy.ipv6, '128'),
    ].filter(entry => entry !== undefined)

    if (address.length === 0) {
      ctx.addIssue({ code: 'custom', message: 'a WireGuard endpoint needs "ip" or "ipv6"' })
      return z.NEVER
    }

    const peers = buildPeers(proxy)
    if (peers.length === 0) {
      ctx.addIssue({ code: 'custom', message: 'a WireGuard endpoint needs "public-key" or a "peers" list' })
      return z.NEVER
    }

    const awg = buildAwg(proxy['amnezia-wg-option'])
    if (awg !== undefined) {
      if (variant === 'upstream') {
        ctx.addIssue({ code: 'custom', message: 'sing-box does not support AmneziaWG without --variant hiddify' })
        return z.NEVER
      }
      return {
        type: 'awg' as const,
        tag: proxy.name,
        ...convertDialFields(proxy),
        address,
        private_key: proxy['private-key'],
        mtu: proxy.mtu,
        awg,
        peers: toAwgPeers(peers),
      }
    }

    return {
      type: 'wireguard' as const,
      tag: proxy.name,
      ...convertDialFields(proxy),
      address,
      private_key: proxy['private-key'],
      mtu: proxy.mtu,
      peers,
    }
  }).pipe(SingboxWireGuardOrAwg)
}

export const WireGuardPipeline = createWireGuardPipeline('upstream')
