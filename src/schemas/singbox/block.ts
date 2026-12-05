import { z } from 'zod'

/**
 * Rejects connections. Unlike the `dns` outbound, deprecated in 1.11.0, removed in
 * 1.13.0 and gone from the registry, `block` is still registered and takes no fields
 */
export const SingboxOutboundBlock = z.object({
  type: z.literal('block'),
  tag: z.string(),
})
