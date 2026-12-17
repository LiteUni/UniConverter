import { z } from 'zod'
import { ClashProxyBaseTLS } from './common/tls.ts'

const sudokuHttpMaskMode = z.enum(['legacy', 'stream', 'poll', 'auto', 'ws'])
const sudokuMultiplexMode = z.enum(['off', 'auto', 'on'])

export const ClashProxySudoku = ClashProxyBaseTLS.extend({
  type: z.literal('sudoku'),
  key: z.string().min(1),
  'aead-method': z.enum(['chacha20-poly1305', 'aes-128-gcm', 'none']).optional(),
  'padding-min': z.number().int().min(0).max(100).optional(),
  'padding-max': z.number().int().min(0).max(100).optional(),
  'table-type': z.enum(['prefer_ascii', 'prefer_entropy', 'up_ascii_down_entropy', 'up_entropy_down_ascii']).optional(),
  'enable-pure-downlink': z.boolean().optional(),
  'custom-table': z.string().optional(),
  'custom-tables': z.array(z.string()).optional(),
  multiplex: sudokuMultiplexMode.optional(),
  'http-mask-multiplex': sudokuMultiplexMode.optional(),
  'http-mask': z.boolean().optional(),
  'http-mask-mode': sudokuHttpMaskMode.optional(),
  'http-mask-tls': z.boolean().optional(),
  'http-mask-host': z.string().optional(),
  'path-root': z.string().optional(),
  httpmask: z
    .object({
      disable: z.boolean().optional(),
      mode: sudokuHttpMaskMode.optional(),
      tls: z.boolean().optional(),
      host: z.string().optional(),
      'path-root': z.string().optional(),
      multiplex: sudokuMultiplexMode.optional(),
    })
    .optional(),
})
