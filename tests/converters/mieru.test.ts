import { MieruPipeline } from '../../src/converters/mieru.ts'

describe('mieru pipeline', () => {
  const base = {
    type: 'mieru' as const,
    name: 'mieru-01',
    server: '203.0.113.10',
    transport: 'tcp',
    username: 'alice',
    password: 'secret',
  }

  it('converts a single port and uppercases transport', () => {
    const result = MieruPipeline.parse({ ...base, port: 8443 })

    expect(result).toMatchObject({
      type: 'mieru',
      tag: 'mieru-01',
      server: '203.0.113.10',
      portBindings: [{ protocol: 'TCP', port: 8443 }],
      username: 'alice',
      password: 'secret',
    })
    expect(result.server_port).toBeUndefined()
  })

  it('converts a port range, dial fields, and udp transport', () => {
    const result = MieruPipeline.parse({
      ...base,
      transport: 'udp',
      'port-range': '2012-2022',
      'dialer-proxy': 'relay',
      multiplexing: 'MULTIPLEXING_LOW',
      'handshake-mode': 'HANDSHAKE_NO_WAIT',
    })

    expect(result).toMatchObject({
      detour: 'relay',
      portBindings: [{ protocol: 'UDP', portRange: '2012-2022' }],
      multiplexing: 'MULTIPLEXING_LOW',
      handshake_mode: 'HANDSHAKE_NO_WAIT',
    })
  })

  it('maps udp: false to network: "tcp"', () => {
    const result = MieruPipeline.parse({ ...base, port: 8443, udp: false })

    expect(result.network).toBe('tcp')
  })

  it.each([
    [{}, 'exactly one of "port" or "port-range"'],
    [{ port: 8443, 'port-range': '2012-2022' }, 'exactly one of "port" or "port-range"'],
    [{ 'port-range': '2022-2012' }, 'invalid mieru port-range'],
    [{ 'port-range': '0-100' }, 'invalid mieru port-range'],
    [{ 'port-range': 'abc' }, 'invalid mieru port-range'],
    [{ port: 8443, transport: 'quic' }, 'mieru transport must be TCP or UDP'],
    [{ port: 8443, multiplexing: 'MULTIPLEXING_OFF' }, 'mieru multiplexing "MULTIPLEXING_OFF"'],
    [{ port: 8443, 'handshake-mode': 'FAST' }, 'mieru handshake-mode "FAST"'],
  ])('rejects invalid mieru options %j', (override, message) => {
    const result = MieruPipeline.safeParse({ ...base, ...override })

    expect(result.success).toBe(false)
    expect(result.error?.issues[0]?.message).toContain(message)
  })
})
