import type { SingboxVariant } from '../convert/options.ts'
import type { SingboxTransportInput } from '../schemas/singbox/common/transport.ts'
import { z } from 'zod'
import { ClashProxyVLESS } from '../schemas/clash/vless.ts'
import { SingboxOutboundVLESS } from '../schemas/singbox/vless.ts'
import { convertDialFields, convertNetwork } from './common/dial.ts'
import { convertMultiplex } from './common/multiplex.ts'
import { convertTls } from './common/tls.ts'
import { convertTransport } from './common/transport.ts'

type VlessProxy = z.infer<typeof ClashProxyVLESS>
type XhttpOpts = NonNullable<VlessProxy['xhttp-opts']>
type XhttpReuse = NonNullable<XhttpOpts['reuse-settings']>
type XhttpDownload = NonNullable<XhttpOpts['download-settings']>
type XhttpTransport = Extract<SingboxTransportInput, { type: 'xhttp' }>
type XhttpXmux = NonNullable<XhttpTransport['xmux']>

const positiveDigitsPattern = /^\d+$/

/** The only flow sing-box implements. */
export const VLESS_FLOW = 'xtls-rprx-vision'

function usesTLS(proxy: {
  tls?: boolean | undefined
  security?: string | undefined
  'reality-opts'?: unknown
  'ech-opts'?: unknown
}): boolean {
  return (
    proxy.tls === true ||
    proxy.security === 'tls' ||
    proxy.security === 'reality' ||
    proxy['reality-opts'] !== undefined ||
    proxy['ech-opts'] !== undefined
  )
}

function stripHostHeader(headers: Record<string, string> | undefined): {
  hostHeader?: string
  headers?: Record<string, string>
} {
  if (headers === undefined) {
    return {}
  }
  let hostHeader: string | undefined
  const remaining: Record<string, string> = {}
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === 'host') {
      hostHeader ??= value
    } else {
      remaining[key] = value
    }
  }
  return {
    hostHeader,
    headers: Object.keys(remaining).length > 0 ? remaining : undefined,
  }
}

function hasPositiveUpperBound(value: string | number | undefined): boolean {
  if (value === undefined) {
    return false
  }
  if (typeof value === 'number') {
    return value > 0
  }
  const trimmed = value.trim()
  if (trimmed === '') {
    return false
  }
  const upper = Number(trimmed.split('-').at(-1))
  return Number.isFinite(upper) && upper > 0
}

function convertReuseSettings(reuse: XhttpReuse | undefined, ctx: z.RefinementCtx): XhttpXmux | undefined | null {
  if (reuse === undefined) {
    return undefined
  }
  if (hasPositiveUpperBound(reuse['max-connections']) && hasPositiveUpperBound(reuse['max-concurrency'])) {
    ctx.addIssue({
      code: 'custom',
      message: 'xhttp reuse-settings cannot specify both max-connections and max-concurrency',
    })
    return null
  }
  return {
    max_concurrency: reuse['max-concurrency'],
    max_connections: reuse['max-connections'],
    c_max_reuse_times: reuse['c-max-reuse-times'],
    h_max_request_times: reuse['h-max-request-times'],
    h_max_reusable_secs: reuse['h-max-reusable-secs'],
    h_keep_alive_period: reuse['h-keep-alive-period'],
  }
}

function nonEmptyHost(host: string | undefined): string | undefined {
  return host !== undefined && host !== '' ? host : undefined
}

function parsePositiveInt(
  value: string | number | undefined,
  field: string,
  ctx: z.RefinementCtx,
): number | undefined | null {
  if (value === undefined) {
    return undefined
  }
  const parsed =
    typeof value === 'number' ? value : positiveDigitsPattern.test(value.trim()) ? Number(value.trim()) : Number.NaN
  if (!Number.isInteger(parsed) || parsed <= 0) {
    ctx.addIssue({ code: 'custom', message: `xhttp ${field} must be a positive integer` })
    return null
  }
  return parsed
}

function buildDownloadTls(
  proxy: VlessProxy,
  downloadSettings: XhttpDownload,
): ReturnType<typeof convertTls> | undefined {
  const enabled =
    downloadSettings.tls === false
      ? false
      : downloadSettings.tls === true ||
        downloadSettings['reality-opts'] !== undefined ||
        downloadSettings['ech-opts'] !== undefined ||
        usesTLS(proxy)
  if (!enabled) {
    return undefined
  }
  return convertTls({
    ...proxy,
    server: downloadSettings.server ?? proxy.server,
    port: downloadSettings.port ?? proxy.port,
    tls: downloadSettings.tls ?? proxy.tls,
    sni: downloadSettings.servername ?? proxy.sni,
    servername: downloadSettings.servername ?? proxy.servername,
    'skip-cert-verify': downloadSettings['skip-cert-verify'] ?? proxy['skip-cert-verify'],
    alpn: downloadSettings.alpn ?? proxy.alpn,
    fingerprint: downloadSettings.fingerprint ?? proxy.fingerprint,
    'client-fingerprint': downloadSettings['client-fingerprint'] ?? proxy['client-fingerprint'],
    'reality-opts': downloadSettings['reality-opts'] ?? proxy['reality-opts'],
    'ech-opts': downloadSettings['ech-opts'] ?? proxy['ech-opts'],
    certificate: downloadSettings.certificate ?? proxy.certificate,
    'private-key': downloadSettings['private-key'] ?? proxy['private-key'],
  })
}

function convertXhttpDownload(
  proxy: VlessProxy,
  opts: XhttpOpts | undefined,
  mainHost: string | undefined,
  mainHeaders: { headers?: Record<string, string> },
  mainXmux: XhttpXmux | undefined,
  ctx: z.RefinementCtx,
): XhttpTransport['download'] | null {
  const downloadSettings = opts?.['download-settings']
  if (downloadSettings === undefined) {
    return undefined
  }
  if (opts?.mode === 'stream-one') {
    ctx.addIssue({ code: 'custom', message: 'xhttp mode "stream-one" cannot be used with download-settings' })
    return null
  }
  const downloadHeaders = stripHostHeader(downloadSettings.headers)
  const downloadXmux =
    downloadSettings['reuse-settings'] !== undefined
      ? convertReuseSettings(downloadSettings['reuse-settings'], ctx)
      : mainXmux
  if (downloadXmux === null) {
    return null
  }
  return {
    server: downloadSettings.server ?? proxy.server,
    server_port: downloadSettings.port ?? proxy.port,
    host: nonEmptyHost(downloadSettings.host) ?? downloadHeaders.hostHeader ?? mainHost,
    path: downloadSettings.path ?? opts?.path,
    headers: downloadSettings.headers !== undefined ? downloadHeaders.headers : mainHeaders.headers,
    xmux: downloadXmux,
    tls: buildDownloadTls(proxy, downloadSettings),
  }
}

function convertXhttpTransport(proxy: VlessProxy, ctx: z.RefinementCtx): XhttpTransport | null {
  const opts = proxy['xhttp-opts']
  const mainHeaders = stripHostHeader(opts?.headers)
  const mainHost = nonEmptyHost(opts?.host) ?? mainHeaders.hostHeader

  const uplinkChunkSize = parsePositiveInt(opts?.['uplink-chunk-size'], 'uplink-chunk-size', ctx)
  const mainXmux = convertReuseSettings(opts?.['reuse-settings'], ctx)
  if (uplinkChunkSize === null || mainXmux === null) {
    return null
  }

  const download = convertXhttpDownload(proxy, opts, mainHost, mainHeaders, mainXmux, ctx)
  if (download === null) {
    return null
  }

  return {
    type: 'xhttp',
    mode: opts?.mode,
    host: mainHost,
    path: opts?.path,
    headers: mainHeaders.headers,
    no_grpc_header: opts?.['no-grpc-header'],
    x_padding_bytes: opts?.['x-padding-bytes'],
    x_padding_obfs_mode: opts?.['x-padding-obfs-mode'],
    x_padding_key: opts?.['x-padding-key'],
    x_padding_header: opts?.['x-padding-header'],
    x_padding_placement: opts?.['x-padding-placement'],
    x_padding_method: opts?.['x-padding-method'],
    uplink_http_method: opts?.['uplink-http-method'],
    session_placement: opts?.['session-placement'],
    session_key: opts?.['session-key'],
    seq_placement: opts?.['seq-placement'],
    seq_key: opts?.['seq-key'],
    uplink_data_placement: opts?.['uplink-data-placement'],
    uplink_data_key: opts?.['uplink-data-key'],
    uplink_chunk_size: uplinkChunkSize,
    sc_max_each_post_bytes: opts?.['sc-max-each-post-bytes'],
    sc_min_posts_interval_ms: opts?.['sc-min-posts-interval-ms'],
    xmux: mainXmux,
    download,
  }
}

type VlessConverterPipeline = z.ZodPipe<
  z.ZodPipe<typeof ClashProxyVLESS, z.ZodTransform<z.input<typeof SingboxOutboundVLESS>, VlessProxy>>,
  typeof SingboxOutboundVLESS
>

export function createVlessPipeline(variant: SingboxVariant): VlessConverterPipeline {
  return ClashProxyVLESS.transform((proxy, ctx): z.input<typeof SingboxOutboundVLESS> => {
    const encryption =
      proxy.encryption !== undefined && proxy.encryption !== '' && proxy.encryption !== 'none'
        ? proxy.encryption
        : undefined
    if (encryption !== undefined && variant === 'upstream') {
      ctx.addIssue({
        code: 'custom',
        message: 'sing-box does not support VLESS encryption without --variant hiddify',
      })
      return z.NEVER
    }

    const isXhttp = proxy.network === 'xhttp' || proxy['xhttp-opts'] !== undefined
    let transport: SingboxTransportInput | undefined
    if (isXhttp) {
      if (variant === 'upstream') {
        ctx.addIssue({
          code: 'custom',
          message: 'sing-box does not support the V2Ray transport "xhttp" without --variant hiddify',
        })
        return z.NEVER
      }
      const converted = convertXhttpTransport(proxy, ctx)
      if (converted === null) {
        return z.NEVER
      }
      transport = converted
    } else {
      transport = convertTransport(proxy)
    }

    return {
      type: 'vless' as const,
      tag: proxy.name,
      server: proxy.server,
      server_port: proxy.port,
      ...convertDialFields(proxy),
      network: convertNetwork(proxy),
      uuid: proxy.uuid,
      // sing-box implements exactly one flow, so anything non-empty normalizes onto it.
      // `convert()` reports the substitution as a warning.
      flow: proxy.flow === undefined ? undefined : VLESS_FLOW,
      encryption,
      packet_encoding: proxy['packet-encoding'],
      transport,
      multiplex: convertMultiplex(proxy.smux),
      // REALITY implies TLS even when `tls: true` is absent, which is how many
      // VLESS+REALITY subscriptions are written.
      tls: usesTLS(proxy) ? convertTls(proxy) : undefined,
    }
  }).pipe(SingboxOutboundVLESS)
}

export const VLESSPipeline = createVlessPipeline('upstream')
