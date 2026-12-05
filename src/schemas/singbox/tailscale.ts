import { z } from 'zod'
import { SingboxDialFields } from './common/base.ts'

/** Tailscale, added as an endpoint in sing-box 1.12.0. */
export const SingboxEndpointTailscale = z.object({
  type: z.literal('tailscale'),
  tag: z.string(),
  state_directory: z.string().optional(),
  auth_key: z.string().optional(),
  control_url: z.string().optional(),
  ephemeral: z.boolean().optional(),
  hostname: z.string().optional(),
  accept_routes: z.boolean().optional(),
  exit_node: z.string().optional(),
  exit_node_allow_lan_access: z.boolean().optional(),
  advertise_routes: z.array(z.string()).optional(),
  advertise_exit_node: z.boolean().optional(),
  udp_timeout: z.string().optional(),
  ...SingboxDialFields,
})
