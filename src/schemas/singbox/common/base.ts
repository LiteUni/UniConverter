import { z } from 'zod'

const SingboxDomainResolver = z.object({
  server: z.string(),
  strategy: z.enum(['prefer_ipv4', 'prefer_ipv6', 'ipv4_only', 'ipv6_only']).optional(),
})

/**
 * sing-box's shared "Dial Fields", accepted by every outbound and endpoint.
 * `domain_strategy` is deliberately absent: deprecated in 1.12.0 and removed in 1.14.0,
 * superseded by `domain_resolver`.
 */
export const SingboxDialFields = {
  detour: z.string().optional(),
  bind_interface: z.string().optional(),
  routing_mark: z.number().optional(),
  tcp_fast_open: z.boolean().optional(),
  tcp_multi_path: z.boolean().optional(),
  domain_resolver: SingboxDomainResolver.optional(),
}

/**
 * `network` restricts which networks an outbound serves. It is NOT a dial field: only
 * some outbounds accept it, and sing-box rejects configs carrying unknown keys, so
 * emitting it on (say) `direct` or `http` would break the whole config.
 */
export const SingboxNetworkField = {
  network: z.enum(['tcp', 'udp']).optional(),
}

export const SingboxOutbound = z.object({
  tag: z.string(),
  server: z.string(),
  server_port: z.number(),
  ...SingboxDialFields,
})
