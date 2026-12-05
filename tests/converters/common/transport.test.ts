import type { ClashProxyBaseVmessOrVLESS } from '../../../src/schemas/clash/common/transport.ts'
import type { z } from 'zod'
import { convertTransport } from '../../../src/converters/common/transport.ts'

type VmessOrVLESSProxy = z.infer<typeof ClashProxyBaseVmessOrVLESS>

function makeVmessOrVLESSProxy(overrides: Partial<VmessOrVLESSProxy> = {}): VmessOrVLESSProxy {
  return {
    name: 'test',
    server: 'example.com',
    port: 443,
    uuid: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
    ...overrides,
  }
}

describe('convertTransport', () => {
  it('returns undefined when no transport options present', () => {
    const result = convertTransport(makeVmessOrVLESSProxy())
    expect(result).toBeUndefined()
  })

  it('converts http-opts to { type: "http" } with path, method, headers', () => {
    const result = convertTransport(
      makeVmessOrVLESSProxy({
        'http-opts': {
          path: ['/path1', '/path2'],
          method: 'PUT',
          headers: {
            'X-Custom': ['value1'],
            Host: ['host.example.com'],
          },
        },
      }),
    )
    expect(result).toEqual({
      type: 'http',
      path: '/path1',
      method: 'PUT',
      headers: {
        'X-Custom': 'value1',
        Host: 'host.example.com',
      },
    })
  })

  it('converts http-opts with missing optional fields', () => {
    const result = convertTransport(
      makeVmessOrVLESSProxy({
        'http-opts': {},
      }),
    )
    expect(result).toEqual({ type: 'http' })
  })

  it('converts h2-opts to { type: "http" } with host and path', () => {
    const result = convertTransport(
      makeVmessOrVLESSProxy({
        'h2-opts': {
          host: ['h2.example.com'],
          path: '/h2path',
        },
      }),
    )
    expect(result).toEqual({
      type: 'http',
      host: ['h2.example.com'],
      path: '/h2path',
    })
  })

  it('converts h2-opts with missing optional fields', () => {
    const result = convertTransport(
      makeVmessOrVLESSProxy({
        'h2-opts': {},
      }),
    )
    expect(result).toEqual({ type: 'http' })
  })

  it('converts ws-opts to { type: "ws" } with path, headers, max_early_data, early_data_header_name', () => {
    const result = convertTransport(
      makeVmessOrVLESSProxy({
        'ws-opts': {
          path: '/wspath',
          headers: { Host: 'ws.example.com' },
          'max-early-data': 2048,
          'early-data-header-name': 'Sec-WebSocket-Protocol',
        },
      }),
    )
    expect(result).toEqual({
      type: 'ws',
      path: '/wspath',
      headers: { Host: 'ws.example.com' },
      max_early_data: 2048,
      early_data_header_name: 'Sec-WebSocket-Protocol',
    })
  })

  it('converts ws-opts with missing optional fields', () => {
    const result = convertTransport(
      makeVmessOrVLESSProxy({
        'ws-opts': {},
      }),
    )
    expect(result).toEqual({ type: 'ws' })
  })

  it('converts ws-opts with v2ray-http-upgrade: true to { type: "httpupgrade" }', () => {
    const result = convertTransport(
      makeVmessOrVLESSProxy({
        'ws-opts': {
          path: '/upgrade',
          headers: { Host: 'upgrade.example.com' },
          'v2ray-http-upgrade': true,
        },
      }),
    )
    expect(result).toEqual({
      type: 'httpupgrade',
      path: '/upgrade',
      headers: { Host: 'upgrade.example.com' },
    })
  })

  it('converts ws-opts httpupgrade with missing optional fields', () => {
    const result = convertTransport(
      makeVmessOrVLESSProxy({
        'ws-opts': {
          'v2ray-http-upgrade': true,
        },
      }),
    )
    expect(result).toEqual({ type: 'httpupgrade' })
  })

  it('converts grpc-opts to { type: "grpc" } with service_name', () => {
    const result = convertTransport(
      makeVmessOrVLESSProxy({
        'grpc-opts': {
          'grpc-service-name': 'my.grpc.service',
        },
      }),
    )
    expect(result).toEqual({
      type: 'grpc',
      service_name: 'my.grpc.service',
    })
  })

  it('converts grpc-opts with missing optional service_name', () => {
    const result = convertTransport(
      makeVmessOrVLESSProxy({
        'grpc-opts': {},
      }),
    )
    expect(result).toEqual({ type: 'grpc' })
  })
})
