import { ShadowQuicPipeline } from '../../src/converters/shadowquic.ts'

describe('shadowquic pipeline', () => {
  const base = {
    type: 'shadowquic' as const,
    name: 'sq-01',
    server: '203.0.113.10',
    port: 443,
    username: 'alice',
    password: 'secret',
  }

  it('converts basic fields', () => {
    const result = ShadowQuicPipeline.parse(base)

    expect(result).toMatchObject({
      type: 'shadowquic',
      tag: 'sq-01',
      server: '203.0.113.10',
      server_port: 443,
      username: 'alice',
      password: 'secret',
    })
  })

  it('maps sni, alpn, udp-over-stream, zero-rtt, and normalizes reno to new_reno', () => {
    const result = ShadowQuicPipeline.parse({
      ...base,
      sni: 'www.example.com',
      alpn: ['h3'],
      'udp-over-stream': true,
      'zero-rtt': true,
      'congestion-controller': 'reno',
      udp: false,
    })

    expect(result).toMatchObject({
      server_name: 'www.example.com',
      alpn: ['h3'],
      udp_over_stream: true,
      zero_rtt_handshake: true,
      congestion_control: 'new_reno',
      network: 'tcp',
    })
  })

  it('rejects unsupported congestion controllers', () => {
    const result = ShadowQuicPipeline.safeParse({
      ...base,
      'congestion-controller': 'bbr3',
    })

    expect(result.success).toBe(false)
    expect(result.error?.issues[0]?.message).toContain('shadowquic congestion-controller "bbr3"')
  })
})
