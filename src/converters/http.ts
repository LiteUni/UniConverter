import type { z } from 'zod'
import { ClashProxyHttp } from '../schemas/clash/http.ts'
import { SingboxOutboundHttp } from '../schemas/singbox/http.ts'
import { convertDialFields } from './common/dial.ts'
import { convertTls } from './common/tls.ts'

export const HttpPipeline = ClashProxyHttp.transform((proxy): z.input<typeof SingboxOutboundHttp> => ({
  type: 'http' as const,
  tag: proxy.name,
  server: proxy.server,
  server_port: proxy.port,
  ...convertDialFields(proxy),
  username: proxy.username,
  // A password without a username is meaningless to sing-box.
  password: proxy.username === undefined ? undefined : proxy.password,
  tls: proxy.tls === true ? convertTls(proxy) : undefined,
})).pipe(SingboxOutboundHttp)
