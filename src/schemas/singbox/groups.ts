import { z } from 'zod'

export const SingboxOutboundSelector = z.object({
  type: z.literal('selector'),
  tag: z.string(),
  outbounds: z.array(z.string()),
  default: z.string().optional(),
})

export const SingboxOutboundURLTest = z.object({
  type: z.literal('urltest'),
  tag: z.string(),
  outbounds: z.array(z.string()),
  url: z.string().optional(),
  interval: z.string().optional(),
  tolerance: z.number().optional(),
  idle_timeout: z.string().optional(),
  interrupt_exist_connections: z.boolean().optional(),
})
