import { Resolver } from 'node:dns/promises'

/**
 * Resolve a proxy's entry host to a single IP address, or `undefined` if it cannot be
 * resolved.
 */
export type HostResolver = (host: string) => Promise<string | undefined>

const DNS_TIMEOUT_MS = 2000

/** c-ares rather than `dns.lookup`: it honours a timeout and skips `/etc/hosts`. */
export function systemResolver(): HostResolver {
  const resolver = new Resolver({ timeout: DNS_TIMEOUT_MS, tries: 1 })
  return async host => {
    try {
      return (await resolver.resolve4(host))[0]
    } catch {
      try {
        return (await resolver.resolve6(host))[0]
      } catch {
        return undefined
      }
    }
  }
}
