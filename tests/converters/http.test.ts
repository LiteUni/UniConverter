import type { ProxyOutboundWithResolver } from '../fixtures/conversion.ts'
import { HttpPipeline } from '../../src/converters/http.ts'
import { parseConvert } from '../fixtures/conversion.ts'
import { minimalHttpProxy, fullHttpProxy } from '../fixtures/proxies.ts'

describe('http pipeline', () => {
  it('converts basic fields without auth', () => {
    const proxy = {
      name: 'test-http',
      server: '10.0.0.1',
      port: 8080,
      type: 'http' as const,
    }

    const result = HttpPipeline.parse(proxy)

    expect(result.type).toBe('http')
    expect(result.tag).toBe('test-http')
    expect(result.server).toBe('10.0.0.1')
    expect(result.server_port).toBe(8080)
    expect(result.username).toBeUndefined()
    expect(result.password).toBeUndefined()
    expect(result.tls).toBeUndefined()
  })

  it('converts with username and password', () => {
    const proxy = {
      name: 'test',
      server: '10.0.0.1',
      port: 8080,
      type: 'http' as const,
      username: 'admin',
      password: 'secret',
    }

    const result = HttpPipeline.parse(proxy)

    expect(result.username).toBe('admin')
    expect(result.password).toBe('secret')
  })

  it('sets username without password when password is undefined', () => {
    const proxy = {
      name: 'test',
      server: '10.0.0.1',
      port: 8080,
      type: 'http' as const,
      username: 'admin',
    }

    const result = HttpPipeline.parse(proxy)

    expect(result.username).toBe('admin')
    expect(result.password).toBeUndefined()
  })

  it('does not set password when username is undefined', () => {
    const proxy = {
      name: 'test',
      server: '10.0.0.1',
      port: 8080,
      type: 'http' as const,
      password: 'secret',
    }

    const result = HttpPipeline.parse(proxy)

    expect(result.username).toBeUndefined()
    expect(result.password).toBeUndefined()
  })

  it('converts with TLS enabled', () => {
    const proxy = {
      name: 'test',
      server: '10.0.0.1',
      port: 443,
      type: 'http' as const,
      tls: true,
      sni: 'proxy.example.com',
      'skip-cert-verify': true,
    }

    const result = HttpPipeline.parse(proxy)

    expect(result.tls).toEqual({
      enabled: true,
      server_name: 'proxy.example.com',
      insecure: true,
    })
  })

  it('omits tls field when tls is undefined', () => {
    const proxy = {
      name: 'test',
      server: '10.0.0.1',
      port: 8080,
      type: 'http' as const,
    }

    const result = HttpPipeline.parse(proxy)

    expect(result.tls).toBeUndefined()
  })
})

describe('http conversion', () => {
  it('converts minimal http proxy', () => {
    const clash = { proxies: [minimalHttpProxy] }
    const result = parseConvert(clash)
    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'http-01') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('http')
    expect(proxyOut!['server']).toBe('198.51.100.2')
    expect(proxyOut!['server_port']).toBe(8080)
  })

  it('converts full http proxy with optional fields', () => {
    const clash = { proxies: [fullHttpProxy] }
    const result = parseConvert(clash)
    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'http-02') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('http')
    expect(proxyOut!['server']).toBe('203.0.113.20')
    expect(proxyOut!['server_port']).toBe(3128)
    expect(proxyOut!['username']).toBe('proxy-user')
    expect(proxyOut!['password']).toBe('proxy-pass')
    expect(proxyOut!['tls']).toBeDefined()
  })
})
