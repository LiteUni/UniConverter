import type { ProxyOutboundWithResolver } from '../fixtures/conversion.ts'
import { parseConvert } from '../fixtures/conversion.ts'
import { minimalShadowsocksProxy } from '../fixtures/proxies.ts'

describe('domain resolver', () => {
  it('maps ip-version "ipv6-prefer" to strategy "prefer_ipv6"', () => {
    const clash = {
      proxies: [{ ...minimalShadowsocksProxy, 'ip-version': 'ipv6-prefer' as const }],
    }
    const options = {
      outbound: { domainresolver: { tag: 'dns-proxy' } },
    }
    const result = parseConvert(clash, {}, options)

    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'ss-01') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.domain_resolver).toBeDefined()
    expect(proxyOut!.domain_resolver?.server).toBe('dns-proxy')
    expect(proxyOut!.domain_resolver?.strategy).toBe('prefer_ipv6')
  })

  it('maps ip-version "ipv4" to strategy "ipv4_only"', () => {
    const clash = {
      proxies: [{ ...minimalShadowsocksProxy, 'ip-version': 'ipv4' as const }],
    }
    const options = {
      outbound: { domainresolver: { tag: 'dns-proxy' } },
    }
    const result = parseConvert(clash, {}, options)

    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'ss-01') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.domain_resolver?.strategy).toBe('ipv4_only')
  })
})
