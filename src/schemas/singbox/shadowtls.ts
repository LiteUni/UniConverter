import { z } from 'zod'
import { SingboxOutbound } from './common/base.ts'
import { SingboxTls } from './common/tls.ts'

/**
 * ShadowTLS is a standalone outbound in sing-box: it is a protocol-agnostic TLS
 * masquerade with no encryption of its own, so the inner proxy reaches it via `detour`.
 */
export const SingboxOutboundShadowTLS = SingboxOutbound.extend({
  type: z.literal('shadowtls'),
  version: z.union([z.literal(1), z.literal(2), z.literal(3)]).optional(),
  password: z.string().optional(),
  tls: SingboxTls,
})
