import type { ProxyOutboundWithResolver } from '../fixtures/conversion.ts'
import { AnyTlsPipeline } from '../../src/converters/anytls.ts'
import { parseConvert } from '../fixtures/conversion.ts'
import { minimalAnyTlsProxy, fullAnyTlsProxy } from '../fixtures/proxies.ts'

describe('anytls pipeline', () => {
  it('converts basic required fields', () => {
    const proxy = {
      name: 'test-anytls',
      server: '1.2.3.4',
      port: 443,
      type: 'anytls' as const,
      password: 'my-secret',
    }

    const result = AnyTlsPipeline.parse(proxy)

    expect(result.type).toBe('anytls')
    expect(result.tag).toBe('test-anytls')
    expect(result.server).toBe('1.2.3.4')
    expect(result.server_port).toBe(443)
    expect(result.password).toBe('my-secret')
    expect(result.tls).toEqual({ enabled: true })
  })

  it('converts TLS via convertTls with sni and skip-cert-verify', () => {
    const proxy = {
      name: 'test',
      server: '1.2.3.4',
      port: 443,
      type: 'anytls' as const,
      password: 'pass',
      sni: 'example.com',
      'skip-cert-verify': true,
      alpn: ['h2', 'http/1.1'],
    }

    const result = AnyTlsPipeline.parse(proxy)

    expect(result.tls).toEqual({
      enabled: true,
      server_name: 'example.com',
      insecure: true,
      alpn: ['h2', 'http/1.1'],
    })
  })

  it('converts idle-session-check-interval with s suffix', () => {
    const proxy = {
      name: 'test',
      server: '1.2.3.4',
      port: 443,
      type: 'anytls' as const,
      password: 'pass',
      'idle-session-check-interval': 30,
    }

    const result = AnyTlsPipeline.parse(proxy)

    expect(result.idle_session_check_interval).toBe('30s')
  })

  it('converts idle-session-timeout with s suffix', () => {
    const proxy = {
      name: 'test',
      server: '1.2.3.4',
      port: 443,
      type: 'anytls' as const,
      password: 'pass',
      'idle-session-timeout': 120,
    }

    const result = AnyTlsPipeline.parse(proxy)

    expect(result.idle_session_timeout).toBe('120s')
  })

  it('converts min-idle-session without suffix', () => {
    const proxy = {
      name: 'test',
      server: '1.2.3.4',
      port: 443,
      type: 'anytls' as const,
      password: 'pass',
      'min-idle-session': 5,
    }

    const result = AnyTlsPipeline.parse(proxy)

    expect(result.min_idle_session).toBe(5)
  })
})

describe('anytls conversion', () => {
  it('converts minimal anytls proxy', () => {
    const clash = { proxies: [minimalAnyTlsProxy] }
    const result = parseConvert(clash)
    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'anytls-01') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('anytls')
    expect(proxyOut!['server']).toBe('198.51.100.1')
    expect(proxyOut!['server_port']).toBe(443)
    expect(proxyOut!['password']).toBe('test-password-123')
  })

  it('converts full anytls proxy with optional fields', () => {
    const clash = { proxies: [fullAnyTlsProxy] }
    const result = parseConvert(clash)
    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'anytls-02') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('anytls')
    expect(proxyOut!['server']).toBe('203.0.113.10')
    expect(proxyOut!['server_port']).toBe(8443)
    expect(proxyOut!['password']).toBe('secure-password-456')
    expect(proxyOut!['tls']).toBeDefined()
    expect((proxyOut!['tls'] as { server_name: string }).server_name).toBe('example.com')
    expect(proxyOut!['idle_session_check_interval']).toBe('60s')
    expect(proxyOut!['idle_session_timeout']).toBe('300s')
    expect(proxyOut!['min_idle_session']).toBe(2)
  })
})
