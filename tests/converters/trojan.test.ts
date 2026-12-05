import type { ClashProxyTrojan } from '../../src/schemas/clash/trojan.ts'
import type { ProxyOutboundWithResolver } from '../fixtures/conversion.ts'
import type { z } from 'zod'
import { TrojanPipeline } from '../../src/converters/trojan.ts'
import { parseConvert } from '../fixtures/conversion.ts'
import { minimalTrojanProxy, fullTrojanProxy } from '../fixtures/proxies.ts'

type TrojanProxy = z.infer<typeof ClashProxyTrojan>

function makeTrojanProxy(overrides: Partial<TrojanProxy> = {}): TrojanProxy {
  return {
    name: 'test-trojan',
    server: '1.2.3.4',
    port: 443,
    type: 'trojan',
    password: 'trojan-pass',
    ...overrides,
  }
}

describe('trojan pipeline', () => {
  it('converts basic fields: password, name → tag', () => {
    const result = TrojanPipeline.parse(makeTrojanProxy())
    expect(result).toEqual({
      type: 'trojan',
      tag: 'test-trojan',
      server: '1.2.3.4',
      server_port: 443,
      password: 'trojan-pass',
      tls: { enabled: true },
    })
  })

  it('converts TLS via convertTls (enabled by default)', () => {
    const result = TrojanPipeline.parse(makeTrojanProxy())
    expect(result.tls).toEqual({ enabled: true })
  })

  it('maps sni to tls server_name', () => {
    const result = TrojanPipeline.parse(makeTrojanProxy({ sni: 'trojan.example.com' }))
    expect(result.tls).toEqual({
      enabled: true,
      server_name: 'trojan.example.com',
    })
  })

  it('handles all TLS options: sni, alpn, skip-cert-verify', () => {
    const result = TrojanPipeline.parse(
      makeTrojanProxy({
        sni: 'full.example.com',
        alpn: ['h2', 'http/1.1'],
        'skip-cert-verify': true,
      }),
    )
    expect(result.tls).toEqual({
      enabled: true,
      server_name: 'full.example.com',
      alpn: ['h2', 'http/1.1'],
      insecure: true,
    })
  })
})

describe('trojan transport', () => {
  const base = { type: 'trojan' as const, name: 't', server: '1.2.3.4', port: 443, password: 'p' }

  // Previously dropped entirely, which produced an unusable config for Trojan over ws/gRPC.
  it('converts ws-opts to a websocket transport', () => {
    const result = TrojanPipeline.parse({
      ...base,
      network: 'ws',
      'ws-opts': { path: '/tj', headers: { Host: 'ws.example.com' } },
    })

    expect(result.transport).toEqual({ type: 'ws', path: '/tj', headers: { Host: 'ws.example.com' } })
  })

  it('converts grpc-opts to a gRPC transport', () => {
    const result = TrojanPipeline.parse({
      ...base,
      network: 'grpc',
      'grpc-opts': { 'grpc-service-name': 'TrojanService' },
    })

    expect(result.transport).toEqual({ type: 'grpc', service_name: 'TrojanService' })
  })

  it('leaves transport unset for plain TCP', () => {
    expect(TrojanPipeline.parse(base).transport).toBeUndefined()
  })
})

describe('trojan conversion', () => {
  it('converts minimal trojan proxy', () => {
    const clash = { proxies: [minimalTrojanProxy] }
    const result = parseConvert(clash)
    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'trojan-01') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('trojan')
    expect(proxyOut!['server']).toBe('198.51.100.8')
    expect(proxyOut!['server_port']).toBe(443)
    expect(proxyOut!['password']).toBe('trojan-password-123')
  })

  it('converts full trojan proxy with optional fields', () => {
    const clash = { proxies: [fullTrojanProxy] }
    const result = parseConvert(clash)
    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'trojan-02') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('trojan')
    expect(proxyOut!['server']).toBe('203.0.113.80')
    expect(proxyOut!['server_port']).toBe(8443)
    expect(proxyOut!['password']).toBe('trojan-secure-password')
    expect(proxyOut!['tls']).toBeDefined()
  })
})
