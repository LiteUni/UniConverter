import type { ClashProxyShadowsocks } from '../../src/schemas/clash/shadowsocks.ts'
import type { ProxyOutboundWithResolver } from '../fixtures/conversion.ts'
import type { z } from 'zod'
import { convert } from '../../src/convert/convert.ts'
import { ShadowsocksPipeline } from '../../src/converters/shadowsocks.ts'
import { parseConvert } from '../fixtures/conversion.ts'
import { fullShadowsocksProxy } from '../fixtures/proxies.ts'

type SSProxy = z.infer<typeof ClashProxyShadowsocks>

function makeSSProxy(overrides: Partial<SSProxy> = {}): SSProxy {
  return {
    name: 'test-ss',
    server: '1.2.3.4',
    port: 8388,
    type: 'ss',
    cipher: 'aes-256-gcm',
    password: 'test-pass',
    ...overrides,
  }
}

describe('shadowsocks pipeline', () => {
  it('converts basic fields: cipher → method, password, name → tag', () => {
    const result = ShadowsocksPipeline.parse(makeSSProxy()).outbound
    expect(result).toEqual({
      type: 'shadowsocks',
      tag: 'test-ss',
      server: '1.2.3.4',
      server_port: 8388,
      method: 'aes-256-gcm',
      password: 'test-pass',
    })
  })

  it('renames plugin "obfs" to "obfs-local"', () => {
    const result = ShadowsocksPipeline.parse(
      makeSSProxy({
        plugin: 'obfs',
        'plugin-opts': { mode: 'http' },
      }),
    ).outbound
    expect(result.plugin).toBe('obfs-local')
  })

  it('keeps plugin "v2ray-plugin" as-is', () => {
    const result = ShadowsocksPipeline.parse(
      makeSSProxy({
        plugin: 'v2ray-plugin',
        'plugin-opts': { mode: 'websocket' },
      }),
    ).outbound
    expect(result.plugin).toBe('v2ray-plugin')
  })

  it('plugin opts: mode only → "mode=http"', () => {
    const result = ShadowsocksPipeline.parse(
      makeSSProxy({
        plugin: 'obfs',
        'plugin-opts': { mode: 'http' },
      }),
    ).outbound
    expect(result.plugin_opts).toBe('mode=http')
  })

  it('plugin opts: mode + host → "mode=http;host=example.com"', () => {
    const result = ShadowsocksPipeline.parse(
      makeSSProxy({
        plugin: 'obfs',
        'plugin-opts': { mode: 'http', host: 'example.com' },
      }),
    ).outbound
    expect(result.plugin_opts).toBe('mode=http;host=example.com')
  })

  it('plugin opts: v2ray-plugin with tls=true → adds ";tls"', () => {
    const result = ShadowsocksPipeline.parse(
      makeSSProxy({
        plugin: 'v2ray-plugin',
        'plugin-opts': { mode: 'websocket', tls: true },
      }),
    ).outbound
    expect(result.plugin_opts).toBe('mode=websocket;tls')
  })

  it('plugin opts: v2ray-plugin with path → adds ";path=/ws"', () => {
    const result = ShadowsocksPipeline.parse(
      makeSSProxy({
        plugin: 'v2ray-plugin',
        'plugin-opts': { mode: 'websocket', path: '/ws' },
      }),
    ).outbound
    expect(result.plugin_opts).toBe('mode=websocket;path=/ws')
  })

  it('plugin opts: v2ray-plugin with mux → adds ";mux=true"', () => {
    const result = ShadowsocksPipeline.parse(
      makeSSProxy({
        plugin: 'v2ray-plugin',
        'plugin-opts': { mode: 'websocket', mux: true },
      }),
    ).outbound
    expect(result.plugin_opts).toBe('mode=websocket;mux=true')
  })

  it('udp-over-tcp: true → { enabled: true }', () => {
    const result = ShadowsocksPipeline.parse(makeSSProxy({ 'udp-over-tcp': true })).outbound
    expect(result.udp_over_tcp).toEqual({ enabled: true })
  })

  it('udp-over-tcp with version → { enabled: true, version: 2 }', () => {
    const result = ShadowsocksPipeline.parse(
      makeSSProxy({
        'udp-over-tcp': true,
        'udp-over-tcp-version': 2,
      }),
    ).outbound
    expect(result.udp_over_tcp).toEqual({ enabled: true, version: 2 })
  })
})

describe('shadowsocks + shadow-tls', () => {
  const proxy = {
    type: 'ss' as const,
    name: 'ss-stls',
    server: '1.2.3.4',
    port: 443,
    cipher: '2022-blake3-aes-128-gcm' as const,
    password: 'inner-password',
    plugin: 'shadow-tls' as const,
    'client-fingerprint': 'chrome',
    'plugin-opts': { host: 'cloud.tencent.com', password: 'stls-password', version: 3 },
  }

  it('splits one Clash proxy into an inner outbound plus a ShadowTLS shell', () => {
    const { outbound, shadowTls } = ShadowsocksPipeline.parse(proxy)

    // The inner outbound reaches the server through the shell, so it has no address.
    expect(outbound.server).toBeUndefined()
    expect(outbound.server_port).toBeUndefined()
    expect(outbound.detour).toBe('ss-stls-shadowtls')
    expect(outbound.method).toBe('2022-blake3-aes-128-gcm')
    expect(outbound.password).toBe('inner-password')
    // The plugin is not passed through as a Shadowsocks plugin.
    expect(outbound.plugin).toBeUndefined()

    expect(shadowTls).toEqual({
      type: 'shadowtls',
      tag: 'ss-stls-shadowtls',
      server: '1.2.3.4',
      server_port: 443,
      version: 3,
      password: 'stls-password',
      tls: {
        enabled: true,
        server_name: 'cloud.tencent.com',
        utls: { enabled: true, fingerprint: 'chrome' },
      },
    })
  })

  it('offers only the inner outbound in proxy groups, never the bare shell', () => {
    const { config } = convert({ proxies: [proxy] })

    const outbounds = config.outbounds!
    expect(outbounds.map(entry => entry.tag)).toContain('ss-stls-shadowtls')

    const selector = outbounds.find(entry => entry.type === 'selector')!
    const urltest = outbounds.find(entry => entry.type === 'urltest')!
    // Selecting a bare ShadowTLS shell would give a tunnel with nothing inside it.
    expect(selector.outbounds).not.toContain('ss-stls-shadowtls')
    expect(urltest.outbounds).toEqual(['ss-stls'])
  })

  it('reports a ShadowTLS version sing-box does not implement', () => {
    const result = ShadowsocksPipeline.safeParse({ ...proxy, 'plugin-opts': { version: 4 } })

    expect(result.success).toBe(false)
    expect(result.error?.issues[0]?.message).toContain('ShadowTLS version 4')
  })
})

describe('shadowsocks conversion', () => {
  it('converts full shadowsocks proxy with optional fields', () => {
    const clash = { proxies: [fullShadowsocksProxy] }
    const result = parseConvert(clash)
    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'ss-02') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('shadowsocks')
    expect(proxyOut!['server']).toBe('203.0.113.50')
    expect(proxyOut!['server_port']).toBe(443)
    expect(proxyOut!['method']).toBe('2022-blake3-aes-256-gcm')
    expect(proxyOut!['password']).toBe('ss-secure-password')
    expect(proxyOut!['plugin']).toBe('v2ray-plugin')
  })
})
