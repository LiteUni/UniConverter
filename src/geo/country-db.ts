import type { CountryResponse } from 'mmdb-lib'
import { readFile } from 'node:fs/promises'
import { Reader } from 'mmdb-lib'

/** Map an IP address to an ISO country code, or `undefined` if the database has no answer. */
export type CountryLookup = (address: string) => string | undefined

/**
 * Load a MaxMind Country database off disk. The only part of this module that does I/O.
 *
 * `registered_country` is a fallback, never a preference. Anycast ranges, including Cloudflare's
 * (behind which plenty of entry hosts sit), carry no `country` at all, so
 * without it they go unlabelled. But where both exist they can disagree: an Alibaba Hong
 * Kong address reads `country: HK, registered_country: US`, and HK is the one that
 * describes where the traffic enters.
 */
export function pickCountry(found: CountryResponse | null): string | undefined {
  return found?.country?.iso_code ?? found?.registered_country?.iso_code
}

export async function readCountryDb(path: string): Promise<CountryLookup> {
  const reader = new Reader<CountryResponse>(await readFile(path))
  return address => pickCountry(reader.get(address))
}
