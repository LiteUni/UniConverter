import type { z } from 'zod'
import { ClashProxyDirect } from '../schemas/clash/direct.ts'
import { SingboxOutboundDirect } from '../schemas/singbox/direct.ts'
import { convertDialFields } from './common/dial.ts'

export const DirectPipeline = ClashProxyDirect.transform((proxy): z.input<typeof SingboxOutboundDirect> => ({
  type: 'direct' as const,
  tag: proxy.name,
  ...convertDialFields(proxy),
})).pipe(SingboxOutboundDirect)
