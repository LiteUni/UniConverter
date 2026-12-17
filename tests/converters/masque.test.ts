import { MasquePipeline } from '../../src/converters/masque.ts'

describe('masque pipeline', () => {
  const base = {
    type: 'masque' as const,
    name: 'masque-01',
    server: '162.159.198.2',
    port: 443,
    'private-key': 'priv-key-b64',
    ip: '172.16.0.2',
  }

  it('converts IPv4 HTTP/3 defaults and strips CIDR prefixes', () => {
    const result = MasquePipeline.parse({
      ...base,
      'public-key': 'pub-key-b64',
      ip: '172.16.0.2/32',
      ipv6: '2606:4700:110:8a36::2/128',
      sni: 'consumer-masque.cloudflareclient.com',
      mtu: 1280,
      'skip-cert-verify': true,
    })

    expect(result).toMatchObject({
      type: 'masque',
      tag: 'masque-01',
      vhttp: 'h3',
      server_name: 'consumer-masque.cloudflareclient.com',
      mtu: 1280,
      tls: { insecure: true },
      device: {
        private_key: 'priv-key-b64',
        endpoint_public_key: 'pub-key-b64',
        ipv4: '172.16.0.2',
        ipv6: '2606:4700:110:8a36::2',
        endpoint_v4: '162.159.198.2:443',
      },
    })
    expect(result.use_ipv6).toBeUndefined()
    expect(result.device.endpoint_h2_v4).toBeUndefined()
    expect(result).not.toHaveProperty('server')
    expect(result).not.toHaveProperty('network')
  })

  it('populates endpoint_h2_v4 when network is h2', () => {
    const result = MasquePipeline.parse({ ...base, network: 'h2' })

    expect(result.vhttp).toBe('h2')
    expect(result.device.endpoint_v4).toBe('162.159.198.2:443')
    expect(result.device.endpoint_h2_v4).toBe('162.159.198.2:443')
  })

  it('sets use_ipv6 and bracketed endpoints for IPv6 servers', () => {
    const result = MasquePipeline.parse({
      ...base,
      server: '[2606:4700:103::2]',
      network: 'h2',
    })

    expect(result.use_ipv6).toBe(true)
    expect(result.device.endpoint_v6).toBe('[2606:4700:103::2]:443')
    expect(result.device.endpoint_h2_v6).toBe('[2606:4700:103::2]:443')
  })

  it.each([
    [{ server: 'engage.cloudflareclient.com' }, 'requires an IP address'],
    [{ ip: undefined, ipv6: undefined }, 'requires "ip" or "ipv6"'],
    [{ ip: 'not-an-ip' }, 'invalid MASQUE IPv4 address'],
    [{ ipv6: '172.16.0.2' }, 'invalid MASQUE IPv6 address'],
    [{ network: 'h3-l4proxy' }, 'MASQUE network "h3-l4proxy"'],
  ])('rejects invalid MASQUE options %j', (override, message) => {
    const result = MasquePipeline.safeParse({ ...base, ...override })

    expect(result.success).toBe(false)
    expect(result.error?.issues[0]?.message).toContain(message)
  })
})
