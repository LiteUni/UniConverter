import { z } from 'zod'

/** mihomo's multiplex block. `protocol` uses the same names as sing-box. */
export const ClashSmux = z.object({
  enabled: z.boolean().optional(),
  protocol: z.enum(['smux', 'yamux', 'h2mux']).optional(),
  'max-connections': z.number().optional(),
  'min-streams': z.number().optional(),
  'max-streams': z.number().optional(),
  padding: z.boolean().optional(),
  // `statistic` and `only-tcp` have no sing-box equivalent and are dropped.
  statistic: z.boolean().optional(),
  'only-tcp': z.boolean().optional(),
  'brutal-opts': z
    .object({
      enabled: z.boolean().optional(),
      up: z.number().optional(),
      down: z.number().optional(),
    })
    .optional(),
})

export type ClashSmuxInput = z.infer<typeof ClashSmux>
