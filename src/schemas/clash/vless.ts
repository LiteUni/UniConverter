import { z } from 'zod'
import { ClashEchOpts, ClashRealityOpts } from './common/tls.ts'
import { ClashProxyBaseVmessOrVLESS } from './common/transport.ts'

const clashRange = z.union([z.string(), z.number()])

const xhttpReuseSettings = z.object({
  'max-concurrency': clashRange.optional(),
  'max-connections': clashRange.optional(),
  'c-max-reuse-times': clashRange.optional(),
  'h-max-request-times': clashRange.optional(),
  'h-max-reusable-secs': clashRange.optional(),
  'h-keep-alive-period': z.number().int().optional(),
})

const xhttpBase = z.object({
  path: z.string().optional(),
  host: z.string().optional(),
  headers: z.record(z.string(), z.string()).optional(),
  'no-grpc-header': z.boolean().optional(),
  'x-padding-bytes': clashRange.optional(),
  'x-padding-obfs-mode': z.boolean().optional(),
  'x-padding-key': z.string().optional(),
  'x-padding-header': z.string().optional(),
  'x-padding-placement': z.string().optional(),
  'x-padding-method': z.string().optional(),
  'uplink-http-method': z.string().optional(),
  'session-placement': z.string().optional(),
  'session-key': z.string().optional(),
  'seq-placement': z.string().optional(),
  'seq-key': z.string().optional(),
  'uplink-data-placement': z.string().optional(),
  'uplink-data-key': z.string().optional(),
  'uplink-chunk-size': clashRange.optional(),
  'sc-max-each-post-bytes': clashRange.optional(),
  'sc-min-posts-interval-ms': clashRange.optional(),
  'reuse-settings': xhttpReuseSettings.optional(),
})

const xhttpDownloadSettings = xhttpBase
  .pick({
    path: true,
    host: true,
    headers: true,
    'reuse-settings': true,
  })
  .extend({
    server: z.string().optional(),
    port: z.number().optional(),
    tls: z.boolean().optional(),
    alpn: z.array(z.string()).optional(),
    'skip-cert-verify': z.boolean().optional(),
    fingerprint: z.string().optional(),
    certificate: z.string().optional(),
    'private-key': z.string().optional(),
    servername: z.string().optional(),
    'client-fingerprint': z.string().optional(),
    'reality-opts': ClashRealityOpts.optional(),
    'ech-opts': ClashEchOpts.optional(),
  })

const ClashXhttpOpts = xhttpBase.extend({
  mode: z.enum(['auto', 'packet-up', 'stream-up', 'stream-one']).optional(),
  'download-settings': xhttpDownloadSettings.optional(),
})

export const ClashProxyVLESS = ClashProxyBaseVmessOrVLESS.extend({
  type: z.literal('vless'),
  network: z.enum(['ws', 'h2', 'http', 'grpc', 'tcp', 'xhttp']).optional(),
  flow: z.string().optional(),
  security: z.enum(['tls', 'reality', 'none']).optional(),
  encryption: z.string().optional(),
  'client-version': z.string().optional(),
  'xhttp-opts': ClashXhttpOpts.optional(),
}).loose()
