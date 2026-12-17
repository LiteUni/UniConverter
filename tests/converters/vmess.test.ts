import type { ClashProxyVmess } from '../../src/schemas/clash/vmess.ts'
import type { ProxyOutboundWithResolver } from '../fixtures/conversion.ts'
import type { z } from 'zod'
import { createVmessPipeline, VmessPipeline } from '../../src/converters/vmess.ts'
import { parseConvert } from '../fixtures/conversion.ts'
import { fullVmessProxy } from '../fixtures/proxies.ts'

type VmessProxy = z.infer<typeof ClashProxyVmess>

function makeVmessProxy(overrides: Partial<VmessProxy> = {}): VmessProxy {
  return {
    name: 'test-vmess',
    server: '1.2.3.4',
    port: 443,
    type: 'vmess',
    uuid: 'b831381d-678a-4521-a398-a97113b03679',
    alterId: 0,
    cipher: 'auto',
    ...overrides,
  }
}

describe('vmess pipeline', () => {
  it('converts basic fields: name → tag, server, port, uuid', () => {
    const result = VmessPipeline.parse(makeVmessProxy())
    expect(result.type).toBe('vmess')
    expect(result.tag).toBe('test-vmess')
    expect(result.server).toBe('1.2.3.4')
    expect(result.server_port).toBe(443)
    expect(result.uuid).toBe('b831381d-678a-4521-a398-a97113b03679')
  })

  it('maps cipher to security and alterId to alter_id', () => {
    const result = VmessPipeline.parse(
      makeVmessProxy({
        cipher: 'aes-128-gcm',
        alterId: 2,
      }),
    )
    expect(result.security).toBe('aes-128-gcm')
    expect(result.alter_id).toBe(2)
  })

  it('converts TLS when tls: true is set', () => {
    const result = VmessPipeline.parse(
      makeVmessProxy({
        tls: true,
        sni: 'vmess.example.com',
        alpn: ['h2'],
      }),
    )
    expect(result.tls).toEqual({
      enabled: true,
      server_name: 'vmess.example.com',
      alpn: ['h2'],
    })
  })

  it('does not set tls when tls field is undefined', () => {
    const result = VmessPipeline.parse(makeVmessProxy())
    expect(result.tls).toBeUndefined()
  })

  it('does not set transport when no opts present', () => {
    const result = VmessPipeline.parse(makeVmessProxy())
    expect(result.transport).toBeUndefined()
  })

  it('converts with TLS and transport together', () => {
    const result = VmessPipeline.parse(
      makeVmessProxy({
        tls: true,
        sni: 'full.example.com',
        'skip-cert-verify': true,
        'grpc-opts': {
          'grpc-service-name': 'my.service',
        },
      }),
    )
    expect(result.tls).toEqual({
      enabled: true,
      server_name: 'full.example.com',
      insecure: true,
    })
    expect(result.transport).toEqual({
      type: 'grpc',
      service_name: 'my.service',
    })
  })
})

describe('packet encoding', () => {
  it.each(['packetaddr', 'xudp'] as const)('vmess maps packet-encoding %s', encoding => {
    const result = VmessPipeline.parse({
      type: 'vmess',
      name: 'v',
      server: '1.2.3.4',
      port: 443,
      uuid: 'u',
      alterId: 0,
      cipher: 'auto',
      'packet-encoding': encoding,
    })

    expect(result.packet_encoding).toBe(encoding)
  })

  it('vmess maps global-padding and authenticated-length', () => {
    const result = VmessPipeline.parse({
      type: 'vmess',
      name: 'v',
      server: '1.2.3.4',
      port: 443,
      uuid: 'u',
      alterId: 0,
      cipher: 'auto',
      'global-padding': true,
      'authenticated-length': true,
    })

    expect(result.global_padding).toBe(true)
    expect(result.authenticated_length).toBe(true)
  })
})

describe('vmess conversion', () => {
  it('converts full vmess proxy with optional fields', () => {
    const clash = { proxies: [fullVmessProxy] }
    const result = parseConvert(clash)
    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'vmess-02') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('vmess')
    expect(proxyOut!['server']).toBe('203.0.113.100')
    expect(proxyOut!['server_port']).toBe(8443)
    expect(proxyOut!['uuid']).toBe('abcdefab-cdef-abcd-efab-cdefabcdefab')
    expect(proxyOut!['security']).toBe('aes-128-gcm')
    expect(proxyOut!['tls']).toBeDefined()
    expect(proxyOut!['transport']).toBeDefined()
  })
})

describe('vmess kcp transport', () => {
  const hiddifyVmess = createVmessPipeline('hiddify')

  it('rejects kcp on upstream and converts kcp with seed and wechat-video header on hiddify', () => {
    const kcpProxy = makeVmessProxy({
      network: 'kcp',
      'mkcp-opts': {
        mtu: 1350,
        tti: 50,
        'uplink-capacity': 20,
        'downlink-capacity': 100,
        'write-buffer': 2097152,
        seed: 'secret-seed',
        header: 'wechat-video',
      },
    })

    const upstream = VmessPipeline.safeParse(kcpProxy)
    expect(upstream.success).toBe(false)
    expect(upstream.error?.issues[0]?.message).toContain('--variant hiddify')

    const result = hiddifyVmess.parse(kcpProxy)
    expect(result.transport).toEqual({
      type: 'kcp',
      mtu: 1350,
      tti: 50,
      uplink_capacity: 20,
      downlink_capacity: 100,
      max_sending_window: 2097152,
    })
    expect(result.finalmask).toEqual({
      udp: [
        { type: 'mkcp-legacy', settings: { value: 'secret-seed' } },
        { type: 'mkcp-legacy', settings: { header: 'wechat' } },
      ],
    })
  })

  it('emits bare mkcp-legacy when seed and header are omitted', () => {
    const result = hiddifyVmess.parse(makeVmessProxy({ network: 'kcp' }))

    expect(result.transport).toEqual({ type: 'kcp' })
    expect(result.finalmask).toEqual({ udp: [{ type: 'mkcp-legacy' }] })
  })

  it('rejects unknown mkcp header types', () => {
    const result = hiddifyVmess.safeParse(
      makeVmessProxy({
        network: 'kcp',
        'mkcp-opts': { header: 'unknown-header' },
      }),
    )

    expect(result.success).toBe(false)
    expect(result.error?.issues[0]?.message).toContain('mKCP header "unknown-header"')
  })
})
