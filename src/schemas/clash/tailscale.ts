import { z } from 'zod'
import { ClashDialFields } from './common/base.ts'

/**
 * Tailscale. Like WireGuard this is an `endpoints` entry, not an outbound, and it has no
 * server address of its own; it dials the coordination server
 */
export const ClashProxyTailscale = z.object({
  type: z.literal('tailscale'),
  name: z.string(),
  'auth-key': z.string().optional(),
  'control-url': z.string().optional(),
  'state-dir': z.string().optional(),
  ephemeral: z.boolean().optional(),
  hostname: z.string().optional(),
  'accept-routes': z.boolean().optional(),
  'exit-node': z.string().optional(),
  'exit-node-allow-lan-access': z.boolean().optional(),
  ...ClashDialFields,
})
