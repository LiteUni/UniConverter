import type { ClashProxyVLESS as ClashProxyVLESSType } from '../../src/schemas/clash/vless.ts'
import type { ProxyOutboundWithResolver } from '../fixtures/conversion.ts'
import type { z } from 'zod'
import { createVlessPipeline, VLESSPipeline } from '../../src/converters/vless.ts'
import { ClashProxyVLESS } from '../../src/schemas/clash/vless.ts'
import { parseConvert } from '../fixtures/conversion.ts'
import { minimalVlessProxy, fullVlessProxy } from '../fixtures/proxies.ts'

type VLESSProxy = z.infer<typeof ClashProxyVLESSType>

function makeVLESSProxy(overrides: Partial<VLESSProxy> = {}): VLESSProxy {
  return {
    name: 'test-vless',
    server: '1.2.3.4',
    port: 443,
    type: 'vless',
    uuid: 'b831381d-678a-4521-a398-a97113b03679',
    ...overrides,
  }
}

describe('vless pipeline', () => {
  it('converts basic fields: name → tag, server, port, uuid', () => {
    const result = VLESSPipeline.parse(makeVLESSProxy())
    expect(result.type).toBe('vless')
    expect(result.tag).toBe('test-vless')
    expect(result.server).toBe('1.2.3.4')
    expect(result.server_port).toBe(443)
    expect(result.uuid).toBe('b831381d-678a-4521-a398-a97113b03679')
  })

  it('converts TLS when tls: true is set', () => {
    const result = VLESSPipeline.parse(
      makeVLESSProxy({
        tls: true,
        sni: 'vless.example.com',
        alpn: ['h2', 'http/1.1'],
      }),
    )
    expect(result.tls).toEqual({
      enabled: true,
      server_name: 'vless.example.com',
      alpn: ['h2', 'http/1.1'],
    })
  })

  it('does not set tls when tls field is undefined', () => {
    const result = VLESSPipeline.parse(makeVLESSProxy())
    expect(result.tls).toBeUndefined()
  })

  it('does not set transport when no opts present', () => {
    const result = VLESSPipeline.parse(makeVLESSProxy())
    expect(result.transport).toBeUndefined()
  })

  it('maps optional flow field', () => {
    const result = VLESSPipeline.parse(
      makeVLESSProxy({
        flow: 'xtls-rprx-vision',
      }),
    )
    expect(result.flow).toBe('xtls-rprx-vision')
  })

  it('converts with TLS and transport together', () => {
    const result = VLESSPipeline.parse(
      makeVLESSProxy({
        tls: true,
        sni: 'full.example.com',
        'skip-cert-verify': true,
        'ws-opts': {
          path: '/ws',
          headers: { Host: 'full.example.com' },
        },
      }),
    )
    expect(result.tls).toEqual({
      enabled: true,
      server_name: 'full.example.com',
      insecure: true,
    })
    expect(result.transport).toEqual({
      type: 'ws',
      path: '/ws',
      headers: { Host: 'full.example.com' },
    })
  })
})

describe('clashProxyVLESS schema', () => {
  it('parses vless with security tls and ws-opts', () => {
    const result = ClashProxyVLESS.safeParse({
      type: 'vless',
      name: 'vless-ws-tls',
      server: '10.0.0.1',
      port: 443,
      uuid: '11111111-2222-3333-4444-555555555555',
      security: 'tls',
      tls: true,
      servername: 'ws.example.com',
      network: 'ws',
      'client-fingerprint': 'chrome',
      'ws-opts': {
        path: '/ws',
        headers: { Host: 'ws.example.com' },
      },
    })
    expect(result.success).toBe(true)
  })

  it('parses vless with security reality and reality-opts', () => {
    const result = ClashProxyVLESS.safeParse({
      type: 'vless',
      name: 'vless-reality',
      server: '10.0.0.2',
      port: 443,
      uuid: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
      security: 'reality',
      tls: true,
      servername: 'target.example.com',
      network: 'tcp',
      flow: 'xtls-rprx-vision',
      'client-fingerprint': 'qq',
      'reality-opts': {
        'public-key': 'abc123',
        'short-id': 'abcd',
      },
    })
    expect(result.success).toBe(true)
  })

  it('parses vless with network tcp and optional fields', () => {
    const result = ClashProxyVLESS.safeParse({
      type: 'vless',
      name: 'vless-tcp',
      server: '10.0.0.3',
      port: 8443,
      uuid: '12345678-1234-1234-1234-123456789abc',
      security: 'tls',
      tls: true,
      network: 'tcp',
      udp: true,
      'skip-cert-verify': true,
      alpn: ['h2', 'http/1.1'],
      encryption: 'none',
      'client-fingerprint': 'chrome',
      tfo: true,
    })
    expect(result.success).toBe(true)
  })

  it('parses vless with ech-opts without failing', () => {
    const result = ClashProxyVLESS.safeParse({
      type: 'vless',
      name: 'vless-ech',
      server: '10.0.0.4',
      port: 443,
      uuid: 'aaaaaaaa-bbbb-cccc-dddd-111111111111',
      tls: true,
      'ech-opts': {
        enable: true,
        config: 'abc',
        'query-server-name': 'example.com',
      },
    })
    expect(result.success).toBe(true)
  })
})

describe('vless pipeline REALITY/ECH', () => {
  it('emits tls.reality from reality-opts', () => {
    const result = VLESSPipeline.parse(
      makeVLESSProxy({
        tls: true,
        sni: 'reality.example.com',
        'reality-opts': { 'public-key': 'pubkey123', 'short-id': 'short456' },
      }),
    )

    expect(result.tls?.reality).toEqual({
      enabled: true,
      public_key: 'pubkey123',
      short_id: 'short456',
    })
    expect(result.tls?.server_name).toBe('reality.example.com')
  })

  it('emits tls even when reality is configured without an explicit tls: true', () => {
    const result = VLESSPipeline.parse(
      makeVLESSProxy({
        security: 'reality',
        'reality-opts': { 'public-key': 'pubkey123' },
      }),
    )

    expect(result.tls?.enabled).toBe(true)
    expect(result.tls?.reality?.public_key).toBe('pubkey123')
  })

  it('does not emit tls.ech when ech-opts is disabled', () => {
    const result = VLESSPipeline.parse(makeVLESSProxy({ tls: true, 'ech-opts': { enable: false } }))

    expect(result.tls?.ech).toBeUndefined()
  })

  it('does not emit a tls block when tls is explicitly false', () => {
    const result = VLESSPipeline.parse(makeVLESSProxy({ tls: false }))

    expect(result.tls).toBeUndefined()
  })
})

describe('packet encoding', () => {
  it('vless maps packet-encoding', () => {
    const result = VLESSPipeline.parse({
      type: 'vless',
      name: 'v',
      server: '1.2.3.4',
      port: 443,
      uuid: 'u',
      'packet-encoding': 'xudp',
    })

    expect(result.packet_encoding).toBe('xudp')
  })
})

describe('vless conversion', () => {
  it('converts minimal vless proxy', () => {
    const clash = { proxies: [minimalVlessProxy] }
    const result = parseConvert(clash)
    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'vless-01') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('vless')
    expect(proxyOut!['server']).toBe('198.51.100.11')
    expect(proxyOut!['server_port']).toBe(443)
    expect(proxyOut!['uuid']).toBe('12345678-1234-1234-1234-123456789abc')
  })

  it('converts full vless proxy with optional fields', () => {
    const clash = { proxies: [fullVlessProxy] }
    const result = parseConvert(clash)
    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'vless-02') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('vless')
    expect(proxyOut!['server']).toBe('203.0.113.110')
    expect(proxyOut!['server_port']).toBe(8443)
    expect(proxyOut!['uuid']).toBe('abcdefab-cdef-abcd-efab-cdefabcdefab')
    expect(proxyOut!['flow']).toBe('xtls-rprx-vision')
    expect(proxyOut!['tls']).toBeDefined()
    expect(proxyOut!['transport']).toBeDefined()
  })
})

describe('vless hiddify extensions', () => {
  const hiddifyVless = createVlessPipeline('hiddify')

  it('handles encryption: none on upstream and emits non-none encryption only on hiddify', () => {
    const encrypted = makeVLESSProxy({ encryption: 'mlkem768x25519plus.random.0rtt.pubkey' })

    expect(VLESSPipeline.parse(makeVLESSProxy({ encryption: 'none' })).encryption).toBeUndefined()
    const upstream = VLESSPipeline.safeParse(encrypted)
    expect(upstream.success).toBe(false)
    expect(upstream.error?.issues[0]?.message).toContain('--variant hiddify')

    const hiddify = hiddifyVless.parse(encrypted)
    expect(hiddify.encryption).toBe('mlkem768x25519plus.random.0rtt.pubkey')
  })

  it('rejects xhttp on upstream and converts xhttp with host header, xmux, and download-settings on hiddify', () => {
    const xhttpProxy = makeVLESSProxy({
      tls: true,
      sni: 'up.example.com',
      network: 'xhttp',
      'xhttp-opts': {
        mode: 'packet-up',
        path: '/xhttp',
        headers: { Host: 'cdn.example.com', 'X-Custom': '1' },
        'x-padding-bytes': '100-1000',
        'uplink-chunk-size': '4096',
        'reuse-settings': {
          'max-connections': 3,
          'h-max-request-times': '600-900',
        },
        'download-settings': {
          server: 'down.example.com',
          port: 8443,
          servername: 'down.example.com',
        },
      },
    })

    const upstream = VLESSPipeline.safeParse(xhttpProxy)
    expect(upstream.success).toBe(false)
    expect(upstream.error?.issues[0]?.message).toContain('--variant hiddify')

    const result = hiddifyVless.parse(xhttpProxy)
    expect(result.transport).toMatchObject({
      type: 'xhttp',
      mode: 'packet-up',
      host: 'cdn.example.com',
      path: '/xhttp',
      headers: { 'X-Custom': '1' },
      x_padding_bytes: '100-1000',
      uplink_chunk_size: 4096,
      xmux: {
        max_connections: 3,
        h_max_request_times: '600-900',
      },
      download: {
        server: 'down.example.com',
        server_port: 8443,
        host: 'cdn.example.com',
        path: '/xhttp',
        headers: { 'X-Custom': '1' },
        tls: {
          enabled: true,
          server_name: 'down.example.com',
        },
      },
    })
  })

  it('omits download.tls when download-settings explicitly sets tls: false', () => {
    const result = hiddifyVless.parse(
      makeVLESSProxy({
        tls: true,
        sni: 'up.example.com',
        network: 'xhttp',
        'xhttp-opts': {
          'download-settings': {
            server: 'down.example.com',
            tls: false,
          },
        },
      }),
    )

    expect(result.transport).toMatchObject({
      type: 'xhttp',
      download: {
        server: 'down.example.com',
        server_port: 443,
      },
    })
    expect((result.transport as { download?: { tls?: unknown } }).download?.tls).toBeUndefined()
  })

  it.each([
    [
      {
        mode: 'stream-one' as const,
        'download-settings': { server: 'down.example.com' },
      },
      'stream-one',
    ],
    [
      {
        'reuse-settings': { 'max-connections': 2, 'max-concurrency': 4 },
      },
      'max-connections and max-concurrency',
    ],
    [
      {
        'uplink-chunk-size': 'abc',
      },
      'uplink-chunk-size',
    ],
  ])('rejects invalid xhttp-opts %j', (xhttpOpts, message) => {
    const result = hiddifyVless.safeParse(
      makeVLESSProxy({
        network: 'xhttp',
        'xhttp-opts': xhttpOpts,
      }),
    )

    expect(result.success).toBe(false)
    expect(result.error?.issues[0]?.message).toContain(message)
  })
})
