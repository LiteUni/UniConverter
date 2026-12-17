import { convert } from '../../src/convert/convert.ts'
import { createWireGuardPipeline, WireGuardPipeline } from '../../src/converters/wireguard.ts'

describe('wireguard pipeline', () => {
  const base = {
    type: 'wireguard' as const,
    name: 'wg-01',
    'private-key': 'cHJpdmF0ZS1rZXk=',
    ip: '10.0.0.2',
    server: '1.2.3.4',
    port: 51820,
    'public-key': 'cHVibGljLWtleQ==',
  }

  it('converts to an endpoint, since sing-box removed the WireGuard outbound in 1.13.0', () => {
    const result = WireGuardPipeline.parse(base)

    expect(result.type).toBe('wireguard')
    expect(result.tag).toBe('wg-01')
    expect(result.private_key).toBe('cHJpdmF0ZS1rZXk=')
    expect(result.peers).toEqual([
      {
        address: '1.2.3.4',
        port: 51820,
        public_key: 'cHVibGljLWtleQ==',
        allowed_ips: ['0.0.0.0/0', '::/0'],
      },
    ])
  })

  it('adds a CIDR prefix when the address has none', () => {
    expect(WireGuardPipeline.parse(base).address).toEqual(['10.0.0.2/32'])
    expect(WireGuardPipeline.parse({ ...base, ip: '10.0.0.2/24', ipv6: 'fd00::2' }).address).toEqual([
      '10.0.0.2/24',
      'fd00::2/128',
    ])
  })

  it('decodes a base64 reserved value into bytes', () => {
    // "AQID" is 0x01 0x02 0x03.
    const result = WireGuardPipeline.parse({ ...base, reserved: 'AQID' })

    expect(result.peers?.[0]?.reserved).toEqual([1, 2, 3])
  })

  it('prefers an explicit peers list over the single-peer form', () => {
    const result = WireGuardPipeline.parse({
      ...base,
      peers: [
        { server: '5.6.7.8', port: 1234, 'public-key': 'cGVlci1vbmU=', 'allowed-ips': ['10.0.0.0/8'] },
        { server: '9.10.11.12', port: 5678, 'public-key': 'cGVlci10d28=' },
      ],
    })

    expect(result.peers).toHaveLength(2)
    expect(result.peers?.[0]?.allowed_ips).toEqual(['10.0.0.0/8'])
    expect(result.peers?.[1]?.public_key).toBe('cGVlci10d28=')
  })

  it.each([
    [{ ip: undefined, ipv6: undefined }, '"ip" or "ipv6"'],
    [{ 'public-key': undefined }, '"public-key" or a "peers" list'],
  ])('reports missing required WireGuard fields', (override, expected) => {
    const result = WireGuardPipeline.safeParse({ ...base, ...override })

    expect(result.success).toBe(false)
    expect(result.error?.issues[0]?.message).toContain(expected)
  })

  it('lands in the top-level endpoints section and is selectable', () => {
    const { config } = convert({ proxies: [base] })

    const endpoints = config.endpoints!
    expect(endpoints).toHaveLength(1)
    expect(endpoints[0]?.tag).toBe('wg-01')
    // It is a usable proxy target, so groups reference it.
    const selector = config.outbounds!.find(entry => entry.type === 'selector')!
    expect(selector.outbounds).toContain('wg-01')
  })

  it('omits the endpoints section entirely when no WireGuard proxy is present', () => {
    const { config } = convert({
      proxies: [{ name: 'ss', type: 'ss', server: '1.2.3.4', port: 1, cipher: 'aes-256-gcm', password: 'p' }],
    })

    expect(config.endpoints).toBeUndefined()
  })

  it('converts amnezia-wg-option to an awg endpoint under hiddify and rejects it under upstream', () => {
    const hiddifyPipeline = createWireGuardPipeline('hiddify')
    const amneziaProxy = {
      ...base,
      'pre-shared-key': 'cHNr',
      'amnezia-wg-option': {
        jc: 4,
        jmin: 40,
        jmax: 70,
        s1: 15,
        s2: 18,
        h1: 1111111,
        h2: '2222222',
        h3: '3333333',
        h4: '4444444',
        i1: '<b 0xc0ffee>',
        'random-trailers': true,
      },
    }

    const upstreamResult = WireGuardPipeline.safeParse(amneziaProxy)
    expect(upstreamResult.success).toBe(false)
    expect(upstreamResult.error?.issues[0]?.message).toContain('--variant hiddify')

    const hiddifyResult = hiddifyPipeline.parse(amneziaProxy)
    expect(hiddifyResult).toMatchObject({
      type: 'awg',
      tag: 'wg-01',
      awg: {
        jc: 4,
        jmin: 40,
        jmax: 70,
        s1: 15,
        s2: 18,
        h1: '1111111',
        h2: '2222222',
        h3: '3333333',
        h4: '4444444',
        i1: '<b 0xc0ffee>',
        random_trailers: true,
      },
      peers: [
        {
          public_key: 'cHVibGljLWtleQ==',
          preshared_key: 'cHNr',
        },
      ],
    })
  })

  it('keeps an empty amnezia-wg-option as a standard wireguard endpoint', () => {
    const hiddifyPipeline = createWireGuardPipeline('hiddify')
    const upstreamResult = WireGuardPipeline.parse({ ...base, 'amnezia-wg-option': {} })
    const hiddifyResult = hiddifyPipeline.parse({ ...base, 'amnezia-wg-option': {} })

    expect(upstreamResult.type).toBe('wireguard')
    expect(hiddifyResult.type).toBe('wireguard')
  })
})
