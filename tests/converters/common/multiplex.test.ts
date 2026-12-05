import { convertMultiplex } from '../../../src/converters/common/multiplex.ts'
import { ShadowsocksPipeline } from '../../../src/converters/shadowsocks.ts'
import { TrojanPipeline } from '../../../src/converters/trojan.ts'
import { VLESSPipeline } from '../../../src/converters/vless.ts'
import { VmessPipeline } from '../../../src/converters/vmess.ts'

describe('convertMultiplex', () => {
  it('maps smux onto multiplex, keeping the shared protocol names', () => {
    expect(
      convertMultiplex({
        enabled: true,
        protocol: 'yamux',
        'max-connections': 4,
        'min-streams': 8,
        'max-streams': 16,
        padding: true,
      }),
    ).toEqual({
      enabled: true,
      protocol: 'yamux',
      max_connections: 4,
      min_streams: 8,
      max_streams: 16,
      padding: true,
    })
  })

  it('carries brutal bandwidth across unchanged, since both sides count Mbps', () => {
    expect(convertMultiplex({ enabled: true, 'brutal-opts': { enabled: true, up: 50, down: 100 } })?.brutal).toEqual({
      enabled: true,
      up_mbps: 50,
      down_mbps: 100,
    })
  })

  it('drops the mihomo-only statistic and only-tcp options', () => {
    const result = convertMultiplex({ enabled: true, statistic: true, 'only-tcp': true })

    expect(result).toEqual({ enabled: true })
  })

  it.each([undefined, { enabled: false }, {}])('returns undefined for %s', smux => {
    expect(convertMultiplex(smux)).toBeUndefined()
  })
})

describe('multiplex reaches the protocols sing-box supports it on', () => {
  const smux = { enabled: true, protocol: 'h2mux' as const, 'max-connections': 4 }
  const expected = { enabled: true, protocol: 'h2mux', max_connections: 4 }

  it('shadowsocks', () => {
    const { outbound } = ShadowsocksPipeline.parse({
      type: 'ss',
      name: 's',
      server: '1.2.3.4',
      port: 1,
      cipher: 'aes-256-gcm',
      password: 'p',
      smux,
    })
    expect(outbound.multiplex).toEqual(expected)
  })

  it('trojan', () => {
    const result = TrojanPipeline.parse({
      type: 'trojan',
      name: 't',
      server: '1.2.3.4',
      port: 443,
      password: 'p',
      smux,
    })
    expect(result.multiplex).toEqual(expected)
  })

  it('vmess', () => {
    const result = VmessPipeline.parse({
      type: 'vmess',
      name: 'v',
      server: '1.2.3.4',
      port: 443,
      uuid: 'u',
      alterId: 0,
      cipher: 'auto',
      smux,
    })
    expect(result.multiplex).toEqual(expected)
  })

  it('vless', () => {
    const result = VLESSPipeline.parse({ type: 'vless', name: 'v', server: '1.2.3.4', port: 443, uuid: 'u', smux })
    expect(result.multiplex).toEqual(expected)
  })
})
