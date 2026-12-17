import type { Options } from '../../src/convert/options.ts'
import type { SingboxTlsInput } from '../../src/schemas/singbox/common/tls.ts'
import type { SingboxConfig } from '../../src/schemas/singbox/config.ts'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import * as yaml from 'yaml'
import { convert } from '../../src/convert/convert.ts'
import { annotateEntryGeo } from '../../src/geo/annotate.ts'
import {
  minimalClashConfig,
  minimalShadowsocksProxy,
  minimalSingboxConfig,
  minimalVmessProxy,
} from '../fixtures/proxies.ts'

function outboundNamed(config: SingboxConfig, tag: string): object {
  return config.outbounds!.find(outbound => outbound.tag === tag)!
}

describe('convert()', () => {
  function parseConvert(
    clashInput: Record<string, unknown>,
    singboxInput: Record<string, unknown> = {},
    options: Options = {},
  ): SingboxConfig {
    return convert(clashInput, singboxInput, options).config
  }

  type OutboundElement = NonNullable<SingboxConfig['outbounds']>[number]

  interface SelectorOutbound {
    type: 'selector'
    tag: string
    outbounds: string[]
    default?: string
  }

  interface UrltestOutbound {
    type: 'urltest'
    tag: string
    outbounds: string[]
  }

  function isSelector(o: OutboundElement): o is SelectorOutbound {
    return 'type' in o && o.type === 'selector'
  }

  function isUrltest(o: OutboundElement): o is UrltestOutbound {
    return 'type' in o && o.type === 'urltest'
  }

  interface DomainResolver {
    server: string
    strategy?: string
  }

  interface ProxyOutboundWithResolver {
    tag: string
    type: string
    domain_resolver?: DomainResolver
    [key: string]: unknown
  }

  it('converts minimal Clash config with one proxy to valid sing-box JSON', () => {
    const clash = { proxies: [minimalShadowsocksProxy] }
    const result = parseConvert(clash)

    expect(result.outbounds).toBeDefined()
    expect(result.outbounds!.length).toBe(3)

    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'ss-01') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('shadowsocks')
    expect(proxyOut!['server']).toBe('198.51.100.5')
    expect(proxyOut!['server_port']).toBe(8388)
    expect(proxyOut!['method']).toBe('aes-256-gcm')
    expect(proxyOut!['password']).toBe('ss-password-123')
  })

  it('handles mixed proxy types (ss + vmess together)', () => {
    const clash = {
      proxies: [minimalShadowsocksProxy, minimalVmessProxy],
    }
    const result = parseConvert(clash)

    const tags = result.outbounds!.map((o: { tag: string }) => o.tag)
    expect(tags).toContain('ss-01')
    expect(tags).toContain('vmess-01')

    const vmessOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'vmess-01') as
      | ProxyOutboundWithResolver
      | undefined
    expect(vmessOut).toBeDefined()
    expect(vmessOut!.type).toBe('vmess')
    expect(vmessOut!['uuid']).toBe('12345678-1234-1234-1234-123456789abc')
  })

  it('creates selector outbound with tag "proxy" and urltest outbound with tag "urltest-proxy"', () => {
    const clash = { proxies: [minimalShadowsocksProxy] }
    const result = parseConvert(clash)

    const selector = result.outbounds!.find(isSelector)
    const urltest = result.outbounds!.find(isUrltest)

    expect(selector).toBeDefined()
    expect(selector!.tag).toBe('proxy')
    expect(urltest).toBeDefined()
    expect(urltest!.tag).toBe('urltest-proxy')
  })

  it('selector includes all proxy tags + urltest tag', () => {
    const clash = {
      proxies: [minimalShadowsocksProxy, minimalVmessProxy],
    }
    const result = parseConvert(clash)

    const selector = result.outbounds!.find(isSelector)
    expect(selector!.outbounds).toContain('urltest-proxy')
    expect(selector!.outbounds).toContain('ss-01')
    expect(selector!.outbounds).toContain('vmess-01')
    expect(selector!.outbounds[0]).toBe('urltest-proxy')
  })

  it('urltest includes all proxy tags', () => {
    const clash = {
      proxies: [minimalShadowsocksProxy, minimalVmessProxy],
    }
    const result = parseConvert(clash)

    const urltest = result.outbounds!.find(isUrltest)
    expect(urltest!.outbounds).toContain('ss-01')
    expect(urltest!.outbounds).toContain('vmess-01')
    expect(urltest!.outbounds).not.toContain('urltest-proxy')
  })

  it('default selector is urltest-proxy', () => {
    const clash = { proxies: [minimalShadowsocksProxy] }
    const result = parseConvert(clash)

    const selector = result.outbounds!.find(isSelector)
    expect(selector!.default).toBe('urltest-proxy')
  })

  it('supports custom selector tags via options.outbound.selector.tag', () => {
    const clash = { proxies: [minimalShadowsocksProxy] }
    const options: Options = {
      outbound: { selector: { tag: ['my-selector', 'another-selector'] } },
    }
    const result = parseConvert(clash, {}, options)

    const selectors = result.outbounds!.filter(isSelector)
    expect(selectors.length).toBe(2)
    expect(selectors[0]!.tag).toBe('my-selector')
    expect(selectors[1]!.tag).toBe('another-selector')

    for (const sel of selectors) {
      expect(sel.outbounds).toContain('urltest-proxy')
      expect(sel.outbounds).toContain('ss-01')
    }
  })

  it('supports custom default outbound via options.outbound.selector.default (ordinal 0)', () => {
    const clash = { proxies: [minimalShadowsocksProxy, minimalVmessProxy] }
    const options: Options = {
      outbound: { selector: { default: 0 } },
    }
    const result = parseConvert(clash, {}, options)

    const selector = result.outbounds!.find(isSelector)
    expect(selector!.default).toBe('ss-01')
  })

  it('throws error for invalid selector default ordinal (out of range)', () => {
    const clash = { proxies: [minimalShadowsocksProxy] }
    const options: Options = {
      outbound: { selector: { default: 99 } },
    }
    expect(() => convert(clash, {}, options)).toThrow('Invalid outbound ordinal number')
  })

  it('handles udp: false → network: "tcp" on the outbound', () => {
    const clash = {
      proxies: [{ ...minimalShadowsocksProxy, udp: false }],
    }
    const result = parseConvert(clash)

    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'ss-01') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!['network']).toBe('tcp')
  })

  it('merges sing-box config (dns, log, etc.) from singboxInput', () => {
    const clash = { proxies: [minimalShadowsocksProxy] }
    const singboxInput = {
      dns: {
        servers: [{ tag: 'google', address: 'tls://8.8.8.8' }],
      },
      log: { level: 'info' },
    }
    const result = parseConvert(clash, singboxInput)

    expect(result['dns']).toBeDefined()
    expect((result['dns'] as { servers: Array<{ tag: string }> }).servers[0]!.tag).toBe('google')
    expect(result['log']).toBeDefined()
    expect((result['log'] as { level: string }).level).toBe('info')
    expect(result.outbounds).toBeDefined()
    expect(result.outbounds!.length).toBe(3)
  })

  it('should match existing test fixture (tests/fixtures/clash.yaml → tests/fixtures/sing-box.json)', () => {
    const clash = yaml.parse(readFileSync(join(import.meta.dirname, '../fixtures/clash.yaml'), 'utf-8')) as Record<
      string,
      unknown
    >
    const expected = JSON.parse(
      readFileSync(join(import.meta.dirname, '../fixtures/sing-box.json'), 'utf-8'),
    ) as SingboxConfig
    const result = parseConvert(clash)
    expect(result).toEqual(expected)
  })

  it('converts all 11 proxy types from minimalClashConfig without error', () => {
    const result = parseConvert(minimalClashConfig)

    expect(result.outbounds!.length).toBe(13)

    const types = result.outbounds!.map((o: { type: string }) => o.type)
    expect(types).toContain('selector')
    expect(types).toContain('urltest')
    expect(types).toContain('shadowsocks')
    expect(types).toContain('vmess')
    expect(types).toContain('vless')
    expect(types).toContain('trojan')
    expect(types).toContain('tuic')
    expect(types).toContain('socks')
    expect(types).toContain('http')
    expect(types).toContain('ssh')
    expect(types).toContain('hysteria')
    expect(types).toContain('hysteria2')
    expect(types).toContain('anytls')
  })

  it('includes outbounds from singboxInput in the result', () => {
    const clash = { proxies: [minimalShadowsocksProxy] }
    const singboxInput = {
      outbounds: [
        {
          type: 'direct' as const,
          tag: 'direct-out',
        },
      ],
    }
    const result = parseConvert(clash, singboxInput)

    const tags = result.outbounds!.map((o: { tag: string }) => o.tag)
    expect(tags).toContain('direct-out')
    const selector = result.outbounds!.find(isSelector)
    expect(selector!.outbounds).toContain('direct-out')
  })

  it('merges minimalSingboxConfig as singboxInput', () => {
    const clash = { proxies: [minimalShadowsocksProxy] }
    const result = parseConvert(clash, minimalSingboxConfig)

    const tags = result.outbounds!.map((o: { tag: string }) => o.tag)
    expect(tags).toContain('ss-01')
    expect(tags).toContain('anytls-01')
    expect(tags).toContain('http-01')
    expect(tags).toContain('hysteria-01')
    expect(tags).toContain('hysteria2-01')
    expect(tags).toContain('socks5-01')
    expect(tags).toContain('ssh-01')
    expect(tags).toContain('trojan-01')
    expect(tags).toContain('tuic-01')
    expect(tags).toContain('vmess-01')
    expect(tags).toContain('vless-01')
  })
})

describe('convert() resilience', () => {
  const goodProxy = {
    name: 'good-ss',
    type: 'ss',
    server: '1.2.3.4',
    port: 8388,
    cipher: 'aes-256-gcm',
    password: 'pw',
  }

  function tagsOf(config: SingboxConfig): string[] {
    return config.outbounds!.map(outbound => outbound.tag)
  }

  it('keeps converting after a proxy that is missing required fields', () => {
    // Previously the whole `proxies` array failed to parse, silently dropping every proxy.
    const { config, warnings } = convert({ proxies: [{ name: 'broken', type: 'ss', server: 'x' }, goodProxy] })

    expect(tagsOf(config)).toContain('good-ss')
    expect(warnings).toHaveLength(1)
    // Named proxy plus the offending field, rather than a bare index.
    expect(warnings[0]).toContain('Skipping proxy "broken" (type: ss)')
    expect(warnings[0]).toContain('port')
  })

  it('falls back to the index when a proxy cannot even be identified', () => {
    const { config, warnings } = convert({ proxies: [{ server: 'x', port: 1 }, goodProxy] })

    expect(tagsOf(config)).toContain('good-ss')
    expect(warnings[0]).toContain('index 0')
  })

  it('skips an unknown proxy type but keeps the rest', () => {
    const { config, warnings } = convert({
      proxies: [{ name: 'weird', type: 'not-a-protocol', server: '1.2.3.4', port: 1 }, goodProxy],
    })

    expect(tagsOf(config)).toEqual(['proxy', 'urltest-proxy', 'good-ss'])
    expect(warnings[0]).toContain('Skipping proxy "weird" (type: not-a-protocol)')
  })

  // Both sides pin on the certificate digest, so only the encoding changes: hex to base64.
  it('converts a pinning fingerprint into certificate_sha256', () => {
    const { config, warnings } = convert({
      proxies: [
        {
          name: 'pinned',
          type: 'trojan',
          server: '1.2.3.4',
          port: 443,
          password: 'pw',
          fingerprint: '7EA15B96CE1E4D4C76CBF48EE86EA7CCA09653BE4E982C054C56DA347B0B9738',
        },
      ],
    })

    expect(outboundNamed(config, 'pinned')).toHaveProperty('tls.certificate_sha256', [
      'fqFbls4eTUx2y/SO6G6nzKCWU75OmCwFTFbaNHsLlzg=',
    ])
    expect(outboundNamed(config, 'pinned')).not.toHaveProperty('tls.utls')
    expect(warnings).toEqual([])
  })

  it('warns that udp-relay-mode is dropped alongside udp-over-stream', () => {
    const { warnings } = convert({
      proxies: [
        {
          name: 'tuic-both',
          type: 'tuic',
          server: '1.2.3.4',
          port: 443,
          uuid: 'aaaaaaaa-bbbb-cccc-dddd-111111111111',
          'udp-relay-mode': 'native',
          'udp-over-stream': true,
        },
      ],
    })

    expect(warnings).toEqual([
      'Dropped "udp-relay-mode" from proxy "tuic-both": sing-box refuses it alongside udp-over-stream',
    ])
  })

  it('warns that tfo is dropped on AnyTLS', () => {
    const { config, warnings } = convert({
      proxies: [{ name: 'anytls-tfo', type: 'anytls', server: '1.2.3.4', port: 443, password: 'pw', tfo: true }],
    })

    expect(warnings).toEqual(['Dropped "tfo" from proxy "anytls-tfo": sing-box refuses it on the AnyTLS outbound'])
    expect(outboundNamed(config, 'anytls-tfo')).not.toHaveProperty('tcp_fast_open')
  })

  it('returns an empty outbound list rather than throwing on a config with no proxies', () => {
    const { config, warnings } = convert({})

    expect(tagsOf(config)).toEqual(['proxy', 'urltest-proxy'])
    expect(warnings).toEqual([])
  })

  it('adopts endpoints supplied by the sing-box input and offers them to the groups', () => {
    const { config, warnings } = convert(
      { proxies: [goodProxy] },
      {
        endpoints: [{ type: 'wireguard', tag: 'wg-provided' }],
      },
    )

    expect(config.endpoints?.map(endpoint => endpoint.tag)).toEqual(['wg-provided'])
    const selector = config.outbounds!.find(outbound => outbound.type === 'selector')!
    expect(selector.outbounds).toContain('wg-provided')
    expect(warnings).toEqual([])
  })

  // A tag is the one thing a group needs to reference an entry, so an entry without one is
  // dropped rather than emitted into a config that sing-box would then reject.
  it.each([
    ['outbound', { outbounds: [{ type: 'direct' }] }],
    ['endpoint', { endpoints: [{ type: 'wireguard' }] }],
  ])('skips an untagged sing-box %s', (kind, singboxInput) => {
    const { config, warnings } = convert({ proxies: [goodProxy] }, singboxInput)

    expect(tagsOf(config)).toEqual(['proxy', 'urltest-proxy', 'good-ss'])
    expect(warnings).toEqual([`Skipping sing-box ${kind} at index 0: missing a string "tag"`])
  })
})

/** The same digest in the three shapes mihomo accepts, and what sing-box wants back. */
const HEX = '7EA15B96CE1E4D4C76CBF48EE86EA7CCA09653BE4E982C054C56DA347B0B9738'
const COLONS = '7E:A1:5B:96:CE:1E:4D:4C:76:CB:F4:8E:E8:6E:A7:CC:A0:96:53:BE:4E:98:2C:05:4C:56:DA:34:7B:0B:97:38'
const BASE64 = 'fqFbls4eTUx2y/SO6G6nzKCWU75OmCwFTFbaNHsLlzg='

function tlsOf(config: SingboxConfig, tag: string): SingboxTlsInput | undefined {
  const outbound = config.outbounds!.find(entry => entry.tag === tag)
  return outbound !== undefined && 'tls' in outbound && outbound.tls !== undefined && 'enabled' in outbound.tls
    ? outbound.tls
    : undefined
}

function pinned(fingerprint: string): { tls: SingboxTlsInput | undefined; warnings: string[] } {
  const { config, warnings } = convert({
    proxies: [
      { name: 'home-01', type: 'trojan', server: '1.2.3.4', port: 443, password: 'pw', sni: 'e.com', fingerprint },
    ],
  })
  return { tls: tlsOf(config, 'home-01'), warnings }
}

describe('fingerprint pinning end to end', () => {
  it('emits certificate_sha256 without a warning', () => {
    const { tls, warnings } = pinned(COLONS)

    expect(tls).toEqual({ enabled: true, server_name: 'e.com', certificate_sha256: [BASE64] })
    expect(warnings).toEqual([])
  })

  // `certificate_sha256` conflicts with `certificate`, which nothing emits any more.
  it('never emits certificate alongside the digest', () => {
    expect(pinned(HEX).tls).not.toHaveProperty('certificate')
  })

  it('warns and drops a fingerprint that is not a digest', () => {
    const { tls, warnings } = pinned('chrome')

    expect(tls).toEqual({ enabled: true, server_name: 'e.com' })
    expect(warnings[0]).toContain('Dropped "fingerprint" from proxy "home-01"')
    expect(warnings[0]).toContain('client-fingerprint')
  })

  // sing-box rejects a `tls` block outright on Shadowsocks, SOCKS, SSH and Snell, so a
  // fingerprint on one of those has nowhere to go.
  it('leaves a proxy that carries no tls block alone', () => {
    const { config, warnings } = convert({
      proxies: [{ name: 'ss-01', type: 'ss', server: '1.2.3.4', port: 8388, cipher: 'aes-256-gcm', password: 'pw' }],
    })

    expect(tlsOf(config, 'ss-01')).toBeUndefined()
    expect(warnings).toEqual([])
  })
})

describe('hiddify variant end to end', () => {
  it('converts Hiddify protocols and extensions with domain resolver and entry geo annotation', async () => {
    const clash = {
      proxies: [
        {
          name: 'mieru-01',
          type: 'mieru',
          server: 'mieru.example.com',
          'port-range': '2012-2022',
          transport: 'TCP',
          username: 'alice',
          password: 'secret',
          'ip-version': 'ipv4-prefer',
        },
        {
          name: 'sudoku-01',
          type: 'sudoku',
          server: '1.2.3.4',
          port: 8443,
          key: 'key',
        },
        {
          name: 'sq-01',
          type: 'shadowquic',
          server: '1.2.3.4',
          port: 443,
          username: 'u',
          password: 'p',
        },
        {
          name: 'tt-01',
          type: 'trusttunnel',
          server: 'vpn.example.com',
          port: 443,
          username: 'u',
          password: 'p',
        },
        {
          name: 'masque-01',
          type: 'masque',
          server: '162.159.198.2',
          port: 443,
          'private-key': 'priv',
          ip: '172.16.0.2/32',
        },
        {
          name: 'awg-01',
          type: 'wireguard',
          'private-key': 'priv',
          'public-key': 'pub',
          ip: '10.0.0.2',
          server: '1.2.3.4',
          port: 51820,
          'amnezia-wg-option': { jc: 3, s1: 10 },
        },
      ],
    }

    const geoWarnings = await annotateEntryGeo(clash, {
      locate: address => (address === '162.159.198.2' ? 'US' : 'JP'),
      resolver: async () => Promise.resolve('1.2.3.4'),
    })
    expect(geoWarnings).toEqual([])

    const { config, warnings } = convert(
      clash,
      {},
      {
        variant: 'hiddify',
        outbound: { domainresolver: { tag: 'dns-out' } },
      },
    )

    expect(warnings).toEqual([])
    const mieruOut = outboundNamed(config, 'mieru-01|IN-JP') as { domain_resolver?: unknown; type: string }
    expect(mieruOut.type).toBe('mieru')
    expect(mieruOut.domain_resolver).toEqual({ server: 'dns-out', strategy: 'prefer_ipv4' })

    expect(config.outbounds!.map(entry => entry.tag)).toEqual(
      expect.arrayContaining(['mieru-01|IN-JP', 'sudoku-01|IN-JP', 'sq-01|IN-JP', 'tt-01|IN-JP', 'masque-01|IN-US']),
    )
    expect(config.endpoints?.map(entry => ({ tag: entry.tag, type: entry.type }))).toEqual([
      { tag: 'awg-01|IN-JP', type: 'awg' },
    ])
  })
})
