import { z } from 'zod'
import { ClashProxyBase } from './common/base.ts'

export const ClashProxyMasque = ClashProxyBase.extend({
  type: z.literal('masque'),
  'private-key': z.string().min(1),
  'public-key': z.string().optional(),
  ip: z.string().optional(),
  ipv6: z.string().optional(),
  uri: z.string().optional(),
  sni: z.string().optional(),
  mtu: z.number().int().positive().optional(),
  'skip-cert-verify': z.boolean().optional(),
  network: z.string().optional(),
})
