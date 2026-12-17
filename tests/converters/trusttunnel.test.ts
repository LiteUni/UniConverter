import { TrustTunnelPipeline } from '../../src/converters/trusttunnel.ts'

describe('trusttunnel pipeline', () => {
  const base = {
    type: 'trusttunnel' as const,
    name: 'tt-01',
    server: 'vpn.example.com',
    port: 443,
    username: 'alice',
    password: 'secret',
  }

  it('always emits tls and never emits network', () => {
    const result = TrustTunnelPipeline.parse({
      ...base,
      sni: 'vpn.example.com',
      'skip-cert-verify': true,
      udp: false,
    })

    expect(result).toMatchObject({
      type: 'trusttunnel',
      tag: 'tt-01',
      server: 'vpn.example.com',
      server_port: 443,
      username: 'alice',
      password: 'secret',
      tls: {
        enabled: true,
        server_name: 'vpn.example.com',
        insecure: true,
      },
    })
    expect(result).not.toHaveProperty('network')
  })

  it('maps quic, health-check, and congestion-controller', () => {
    const result = TrustTunnelPipeline.parse({
      ...base,
      quic: true,
      'health-check': true,
      'congestion-controller': 'reno',
      'client-fingerprint': 'chrome',
    })

    expect(result).toMatchObject({
      quic: true,
      health_check: true,
      quic_congestion_control: 'reno',
      tls: {
        enabled: true,
        utls: { enabled: true, fingerprint: 'chrome' },
      },
    })
  })
})
