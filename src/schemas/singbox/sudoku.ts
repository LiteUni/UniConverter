import { z } from 'zod'
import { SingboxOutbound } from './common/base.ts'
import { SingboxTls } from './common/tls.ts'

const sudokuHttpMaskMode = z.enum(['legacy', 'stream', 'poll', 'auto', 'ws'])
const sudokuMultiplexMode = z.enum(['off', 'auto', 'on'])

export const SingboxOutboundSudoku = SingboxOutbound.extend({
  type: z.literal('sudoku'),
  key: z.string(),
  aead_method: z.enum(['chacha20-poly1305', 'aes-128-gcm', 'none']).optional(),
  padding_min: z.number().optional(),
  padding_max: z.number().optional(),
  table_type: z.enum(['prefer_ascii', 'prefer_entropy', 'up_ascii_down_entropy', 'up_entropy_down_ascii']).optional(),
  enable_pure_downlink: z.boolean().optional(),
  custom_table: z.string().optional(),
  custom_tables: z.array(z.string()).optional(),
  multiplex: sudokuMultiplexMode.optional(),
  http_mask: z
    .object({
      enabled: z.boolean(),
      mode: sudokuHttpMaskMode.optional(),
      host: z.string().optional(),
      path_root: z.string().optional(),
      multiplex: sudokuMultiplexMode.optional(),
      tls: SingboxTls.optional(),
    })
    .optional(),
})
