import { AnyTlsPipeline } from '../../../src/converters/anytls.ts'
import { convertDialFields, convertNetwork } from '../../../src/converters/common/dial.ts'
import { DirectPipeline } from '../../../src/converters/direct.ts'
import { HttpPipeline } from '../../../src/converters/http.ts'
import { Socks5Pipeline } from '../../../src/converters/socks.ts'
import { SSHPipeline } from '../../../src/converters/ssh.ts'
import { TUICPipeline } from '../../../src/converters/tuic.ts'
import { VLESSPipeline } from '../../../src/converters/vless.ts'

describe('convertDialFields', () => {
  it('maps every mihomo dial option onto its sing-box name', () => {
    expect(
      convertDialFields({
        udp: false,
        tfo: true,
        mptcp: true,
        'interface-name': 'utun0',
        'routing-mark': 255,
        'dialer-proxy': 'upstream',
      }),
    ).toEqual({
      detour: 'upstream',
      bind_interface: 'utun0',
      routing_mark: 255,
      tcp_fast_open: true,
      tcp_multi_path: true,
    })
  })

  // `network` is a per-outbound field, not a dial field, so it must not leak in here:
  // sing-box rejects configs carrying unknown keys.
  it('does not emit network, which only some outbounds accept', () => {
    expect(convertDialFields({ udp: false })).not.toHaveProperty('network')
  })
})

describe('convertNetwork', () => {
  it('narrows to tcp only when udp is explicitly disabled', () => {
    expect(convertNetwork({ udp: false })).toBe('tcp')
    expect(convertNetwork({ udp: true })).toBeUndefined()
    expect(convertNetwork({})).toBeUndefined()
  })
})

describe('network is emitted only where sing-box accepts it', () => {
  const udpOff = { udp: false }

  it.each([
    ['socks5', Socks5Pipeline, { type: 'socks5', name: 'p', server: '1.2.3.4', port: 1080 }],
    ['tuic', TUICPipeline, { type: 'tuic', name: 'p', server: '1.2.3.4', port: 443, uuid: 'u' }],
    ['vless', VLESSPipeline, { type: 'vless', name: 'p', server: '1.2.3.4', port: 443, uuid: 'u' }],
  ] as const)('%s carries network', (_name, pipeline, proxy) => {
    expect(pipeline.parse({ ...proxy, ...udpOff }).network).toBe('tcp')
  })

  // These outbounds have no `network` field at all; emitting one would make sing-box
  // reject the whole config.
  it.each([
    ['http', HttpPipeline, { type: 'http', name: 'p', server: '1.2.3.4', port: 8080 }],
    ['ssh', SSHPipeline, { type: 'ssh', name: 'p', server: '1.2.3.4', port: 22, username: 'root' }],
    ['anytls', AnyTlsPipeline, { type: 'anytls', name: 'p', server: '1.2.3.4', port: 443, password: 'pw' }],
    ['direct', DirectPipeline, { type: 'direct', name: 'p' }],
  ] as const)('%s never carries network', (_name, pipeline, proxy) => {
    expect(pipeline.parse({ ...proxy, ...udpOff })).not.toHaveProperty('network')
  })
})

describe('dial fields reach every protocol', () => {
  const dial = { tfo: true, mptcp: true, 'interface-name': 'utun0', 'routing-mark': 255, 'dialer-proxy': 'upstream' }

  const cases = [
    ['tuic', TUICPipeline, { type: 'tuic', name: 't', server: '1.2.3.4', port: 443, uuid: 'u' }],
    [
      'vless',
      VLESSPipeline,
      { type: 'vless', name: 'v', server: '1.2.3.4', port: 443, uuid: 'aaaaaaaa-bbbb-cccc-dddd-111111111111' },
    ],
    ['ssh', SSHPipeline, { type: 'ssh', name: 's', server: '1.2.3.4', port: 22, username: 'root' }],
  ] as const

  it.each(cases)('%s carries dial fields through', (_name, pipeline, proxy) => {
    const result = pipeline.parse({ ...proxy, ...dial })

    expect(result.tcp_fast_open).toBe(true)
    expect(result.tcp_multi_path).toBe(true)
    expect(result.bind_interface).toBe('utun0')
    expect(result.routing_mark).toBe(255)
    expect(result.detour).toBe('upstream')
  })
})
