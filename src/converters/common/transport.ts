import type { ClashProxyBaseTransportInput } from '../../schemas/clash/common/transport.ts'
import type { SingboxTransportInput } from '../../schemas/singbox/common/transport.ts'

/**
 * Map the Clash `*-opts` transport blocks onto a sing-box transport, if any apply.
 * Used by Vmess, VLESS and Trojan; sing-box's Trojan outbound takes a `transport` too
 */
export function convertTransport(
  proxy: Omit<ClashProxyBaseTransportInput, 'network'>,
): SingboxTransportInput | undefined {
  const httpOpts = proxy['http-opts']
  if (httpOpts !== undefined) {
    return {
      type: 'http',
      // sing-box takes a single path where Clash takes a list.
      path: httpOpts.path?.[0],
      method: httpOpts.method,
      headers:
        httpOpts.headers === undefined
          ? undefined
          : Object.fromEntries(
              Object.entries(httpOpts.headers)
                .filter(([, value]) => value[0] !== undefined)
                .map(([key, value]) => [key, value[0] as string]),
            ),
    }
  }

  const h2Opts = proxy['h2-opts']
  if (h2Opts !== undefined) {
    return { type: 'http', host: h2Opts.host, path: h2Opts.path }
  }

  const wsOpts = proxy['ws-opts']
  if (wsOpts !== undefined) {
    return wsOpts['v2ray-http-upgrade'] === true
      ? { type: 'httpupgrade', path: wsOpts.path, headers: wsOpts.headers }
      : {
          type: 'ws',
          path: wsOpts.path,
          headers: wsOpts.headers,
          max_early_data: wsOpts['max-early-data'],
          early_data_header_name: wsOpts['early-data-header-name'],
        }
  }

  const grpcOpts = proxy['grpc-opts']
  if (grpcOpts !== undefined) {
    return { type: 'grpc', service_name: grpcOpts['grpc-service-name'] }
  }

  return undefined
}
