import type { ClashProxyRaw } from '../schemas/clash/config.ts'
import type { z } from 'zod'
import { certificateSha256 } from '../converters/common/tls.ts'
import { VLESS_FLOW } from '../converters/vless.ts'

/**
 * Differences between what the Clash proxy asked for and what sing-box can express, short
 * of dropping the proxy. A converter's only channel is `ctx.addIssue`, which skips the
 * proxy outright, so anything milder is reported from here instead.
 */
export function normalizations(proxy: z.infer<typeof ClashProxyRaw>): string[] {
  const notes: string[] = []

  if (proxy.type === 'vless' && proxy.flow !== undefined && proxy.flow !== VLESS_FLOW) {
    notes.push(`Normalized VLESS flow "${proxy.flow}" to "${VLESS_FLOW}" for proxy "${proxy.name}"`)
  }
  if (proxy.fingerprint !== undefined && certificateSha256(proxy.fingerprint) === undefined) {
    notes.push(
      `Dropped "fingerprint" from proxy "${proxy.name}": expected a hex SHA-256 certificate digest, which is what mihomo pins on; a browser name belongs in "client-fingerprint"`,
    )
  }
  if (proxy['udp-over-stream'] === true && proxy['udp-relay-mode'] !== undefined) {
    notes.push(`Dropped "udp-relay-mode" from proxy "${proxy.name}": sing-box refuses it alongside udp-over-stream`)
  }
  if (proxy.type === 'anytls' && proxy.tfo === true) {
    notes.push(`Dropped "tfo" from proxy "${proxy.name}": sing-box refuses it on the AnyTLS outbound`)
  }

  return notes
}
