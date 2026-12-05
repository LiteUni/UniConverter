import type { ClashProxySocks5 } from '../../src/schemas/clash/socks.ts'
import type { ProxyOutboundWithResolver } from '../fixtures/conversion.ts'
import type { z } from 'zod'
import { convert } from '../../src/convert/convert.ts'
import { Socks5Pipeline } from '../../src/converters/socks.ts'
import { parseConvert } from '../fixtures/conversion.ts'
import { minimalSocks5Proxy, fullSocks5Proxy, minimalShadowsocksProxy } from '../fixtures/proxies.ts'

type SocksProxy = z.infer<typeof ClashProxySocks5>

function makeSocksProxy(overrides: Partial<SocksProxy> = {}): SocksProxy {
  return {
    name: 'test-socks',
    server: '1.2.3.4',
    port: 1080,
    type: 'socks5',
    ...overrides,
  }
}

describe('socks5 pipeline', () => {
  it('converts basic fields without auth', () => {
    const result = Socks5Pipeline.parse(makeSocksProxy())
    expect(result).toEqual({
      type: 'socks',
      tag: 'test-socks',
      server: '1.2.3.4',
      server_port: 1080,
    })
  })

  it('includes username when provided', () => {
    const result = Socks5Pipeline.parse(makeSocksProxy({ username: 'user1' }))
    expect(result.username).toBe('user1')
  })

  it('includes username and password when both provided', () => {
    const result = Socks5Pipeline.parse(makeSocksProxy({ username: 'user1', password: 'pass1' }))
    expect(result.username).toBe('user1')
    expect(result.password).toBe('pass1')
  })

  it('does not include password without username', () => {
    const result = Socks5Pipeline.parse(makeSocksProxy({ password: 'pass1' }))
    expect(result.username).toBeUndefined()
    expect(result.password).toBeUndefined()
  })

  it('rejects tls=true without throwing', () => {
    const result = Socks5Pipeline.safeParse(makeSocksProxy({ tls: true }))

    expect(result.success).toBe(false)
    expect(result.error?.issues[0]?.message).toBe('sing-box does not support a TLS layer on SOCKS')
  })
})

describe('socks conversion', () => {
  it('converts minimal socks5 proxy', () => {
    const clash = { proxies: [minimalSocks5Proxy] }
    const result = parseConvert(clash)
    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'socks5-01') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('socks')
    expect(proxyOut!['server']).toBe('198.51.100.6')
    expect(proxyOut!['server_port']).toBe(1080)
  })

  it('skips a socks5 proxy carrying tls instead of aborting the whole conversion', () => {
    const clash = { proxies: [fullSocks5Proxy, minimalShadowsocksProxy] }
    const { config, warnings } = convert(clash, {}, {})

    const tags = config.outbounds!.map(outbound => outbound.tag)
    expect(tags).not.toContain('socks5-02')
    // The rest of the subscription still converts.
    expect(tags).toContain('ss-01')
    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toContain('sing-box does not support a TLS layer on SOCKS')
  })
})
