import { OpenVPNPipeline } from '../../src/converters/openvpn.ts'

describe('openvpn pipeline', () => {
  const base = {
    type: 'openvpn' as const,
    name: 'ovpn-01',
    server: '1.2.3.4',
    ca: '-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----',
    username: 'user',
    password: 'pass',
  }

  it('defaults the port to 1194, matching mihomo and OpenVPN', () => {
    expect(OpenVPNPipeline.parse(base).server_port).toBe(1194)
    expect(OpenVPNPipeline.parse({ ...base, port: 443 }).server_port).toBe(443)
  })

  it('maps inline PEM onto the TLS certificate fields', () => {
    const result = OpenVPNPipeline.parse({
      ...base,
      cert: '-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----',
      key: '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----',
    })

    expect(result.tls.certificate).toEqual([base.ca])
    expect(result.tls.client_certificate?.[0]).toContain('CERT')
    expect(result.tls.client_key?.[0]).toContain('KEY')
  })

  it('takes the transport protocol from proto, not from udp', () => {
    expect(OpenVPNPipeline.parse({ ...base, proto: 'tcp' }).network).toBe('tcp')
    // `udp: false` narrows other protocols to TCP, but here it must not touch the transport.
    expect(OpenVPNPipeline.parse({ ...base, proto: 'udp', udp: false }).network).toBe('udp')
  })

  it.each([
    ['tls-crypt-v2', 'tls_crypt_v2'],
    ['tls-crypt', 'tls_crypt'],
    ['tls-auth', 'tls_auth'],
  ] as const)('wraps the control channel from %s', (clashKey, singboxType) => {
    const result = OpenVPNPipeline.parse({ ...base, [clashKey]: 'KEYDATA' })

    expect(result.tls.control_wrap?.type).toBe(singboxType)
    expect(result.tls.control_wrap?.key).toEqual(['KEYDATA'])
  })

  it('only passes key-direction values sing-box can express', () => {
    expect(
      OpenVPNPipeline.parse({ ...base, 'tls-auth': 'K', 'key-direction': 'client' }).tls.control_wrap?.direction,
    ).toBe('client')
    // mihomo's default "bidirectional" has no sing-box equivalent.
    expect(
      OpenVPNPipeline.parse({ ...base, 'tls-auth': 'K', 'key-direction': 'bidirectional' }).tls.control_wrap?.direction,
    ).toBeUndefined()
  })

  it('treats the legacy cipher as the data-cipher fallback', () => {
    expect(OpenVPNPipeline.parse({ ...base, cipher: 'AES-128-GCM' }).data_ciphers_fallback).toBe('AES-128-GCM')
    // An explicit fallback wins.
    expect(
      OpenVPNPipeline.parse({ ...base, cipher: 'AES-128-GCM', 'data-ciphers-fallback': 'AES-256-CBC' })
        .data_ciphers_fallback,
    ).toBe('AES-256-CBC')
  })

  it('converts second-based timers to duration strings', () => {
    const result = OpenVPNPipeline.parse({ ...base, ping: 10, 'ping-restart': 120, 'handshake-timeout': 60 })

    expect(result.ping_interval).toBe('10s')
    expect(result.ping_restart).toBe('120s')
    expect(result.handshake_window).toBe('60s')
  })

  it('reports TAP devices, which sing-box cannot provide', () => {
    const result = OpenVPNPipeline.safeParse({ ...base, dev: 'tap' })

    expect(result.success).toBe(false)
    expect(result.error?.issues[0]?.message).toContain('OpenVPN device "tap"')
  })
})
