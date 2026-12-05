import type { ClashProxyBaseTLSInput } from '../../schemas/clash/common/tls.ts'
import type { SingboxTlsInput } from '../../schemas/singbox/common/tls.ts'
import { Buffer } from 'node:buffer'

/** sing-box takes PEM as a list of lines and joins them back with newlines. */
function splitPem(pem: string | undefined): string[] | undefined {
  const lines = pem?.split('\n').filter(line => line.trim() !== '')
  return lines === undefined || lines.length === 0 ? undefined : lines
}

/** A SHA-256 digest as mihomo writes it: hex, upper or lower case, colons optional. */
const CERTIFICATE_FINGERPRINT = /^(?:[\da-f]{2}:?){32}$/i

/**
 * Both sides pin on the SHA-256 of the whole certificate, so only the encoding differs:
 * mihomo writes hex, sing-box reads base64.
 *
 * Anything that is not that digest, such as a browser name left over from the days when
 * `fingerprint` meant uTLS or a truncated hash, is no pin at all, and mihomo rejects it too.
 * `convert` reports the drop.
 */
export function certificateSha256(fingerprint: string | undefined): string[] | undefined {
  if (fingerprint === undefined || !CERTIFICATE_FINGERPRINT.test(fingerprint.trim())) {
    return undefined
  }
  return [Buffer.from(fingerprint.trim().replaceAll(':', ''), 'hex').toString('base64')]
}

/**
 * mihomo carries the ECH config list as bare base64, sing-box as PEM.
 *
 * Handing the base64 over unwrapped is accepted by the JSON decoder and then fails at
 * startup with "invalid ECH configs pem".
 */
function echConfig(config: string | undefined): string[] | undefined {
  const base64 = config?.trim()
  return base64 === undefined || base64 === ''
    ? undefined
    : ['-----BEGIN ECH CONFIGS-----', base64, '-----END ECH CONFIGS-----']
}

/**
 * Build the sing-box TLS transport from a Clash proxy.
 *
 * REALITY, ECH and uTLS are handled here rather than per-protocol: previously they were
 * only wired up in the Hysteria2 converter, which cannot use REALITY at all since it is
 * QUIC-based, while VLESS, the protocol that actually needs them, silently dropped them
 *
 * `certificate`/`private-key` are the client half of a mutual-TLS pair, not a CA to trust;
 * the name is misleading on the mihomo side
 */
export function convertTls(proxy: ClashProxyBaseTLSInput): SingboxTlsInput {
  const realityOpts = proxy['reality-opts']
  const echOpts = proxy['ech-opts']
  const clientCertificate = splitPem(proxy.certificate)
  const clientKey = splitPem(proxy['private-key'])
  // sing-box refuses a lone half: "client certificate and client key must be provided together".
  const mutualTLS = clientCertificate !== undefined && clientKey !== undefined

  return {
    enabled: true,
    // `sni` wins over the deprecated `servername`.
    server_name: proxy.sni ?? proxy.servername,
    insecure: proxy['skip-cert-verify'] === true ? true : undefined,
    alpn: proxy.alpn,
    certificate_sha256: certificateSha256(proxy.fingerprint),
    client_certificate: mutualTLS ? clientCertificate : undefined,
    client_key: mutualTLS ? clientKey : undefined,
    reality:
      realityOpts === undefined
        ? undefined
        : { enabled: true, public_key: realityOpts['public-key'], short_id: realityOpts['short-id'] },
    ech: echOpts?.enable === true ? { enabled: true, config: echConfig(echOpts.config) } : undefined,
    utls:
      proxy['client-fingerprint'] === undefined
        ? undefined
        : { enabled: true, fingerprint: proxy['client-fingerprint'] },
  }
}
