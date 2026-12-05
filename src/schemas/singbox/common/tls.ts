import { z } from 'zod'
import { SingboxOutbound } from './base.ts'

/**
 * TLS transport shared by every outbound that can carry TLS.
 *
 * `reality`/`ech`/`utls` belong here rather than on a single protocol: any TLS-capable
 * outbound may use them, and VLESS in particular needs REALITY to produce a usable config.
 *
 * The PEM-shaped fields are lists of lines, which sing-box joins with newlines.
 */
export const SingboxTls = z.object({
  enabled: z.boolean(),
  disable_sni: z.boolean().optional(),
  server_name: z.string().optional(),
  insecure: z.boolean().optional(),
  alpn: z.array(z.string()).optional(),
  certificate: z.array(z.string()).optional(),
  /**
   * Base64 SHA-256 digests. `certificate_sha256` covers the whole certificate, the same
   * thing mihomo's `fingerprint` hashes, while the other covers only the public key.
   * Both conflict with `certificate`/`certificate_path`, which this converter never emits.
   */
  certificate_sha256: z.array(z.string()).optional(),
  certificate_public_key_sha256: z.array(z.string()).optional(),
  client_certificate: z.array(z.string()).optional(),
  client_key: z.array(z.string()).optional(),
  reality: z
    .object({
      enabled: z.boolean(),
      public_key: z.string(),
      short_id: z.string().optional(),
    })
    .optional(),
  ech: z
    .object({
      enabled: z.boolean(),
      config: z.array(z.string()).optional(),
    })
    .optional(),
  utls: z
    .object({
      enabled: z.boolean(),
      fingerprint: z.string(),
    })
    .optional(),
})

export const SingboxOutboundBaseTLS = SingboxOutbound.extend({
  tls: SingboxTls.optional(),
})

export type SingboxTlsInput = z.infer<typeof SingboxTls>
