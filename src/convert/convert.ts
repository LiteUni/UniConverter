import type { ConvertedProxy } from '../converters/envelope.ts'
import type { SingboxAnyEndpoint, SingboxAnyOutbound, SingboxConfig } from '../schemas/singbox/config.ts'
import type { Options } from './options.ts'
import type { z } from 'zod'
import { primaryType } from '../converters/envelope.ts'
import { proxyToOutbound } from '../converters/index.ts'
import { merge } from '../object.ts'
import { Clash, ClashProxyRaw } from '../schemas/clash/config.ts'
import { SingboxConfigSchema, SingboxTaggedOutbound } from '../schemas/singbox/config.ts'
import { applyDomainResolver } from './domain-resolver.ts'
import { buildGroupOutbounds } from './groups.ts'
import { normalizations } from './normalizations.ts'

export interface ConvertResult {
  config: SingboxConfig
  /** Non-fatal problems: skipped proxies, normalized values. Never written to the console. */
  warnings: string[]
}

/**
 * URLTest picks the lowest-latency member, so including these would defeat it: `direct`
 * always wins the race, and `block` always fails it. They stay selectable by hand.
 */
const NOT_LATENCY_TESTABLE = new Set(['direct', 'block'])

export function convert(clashInput: unknown, singboxInput: unknown = {}, options: Options = {}): ConvertResult {
  const warnings: string[] = []
  const allOutbounds: SingboxAnyOutbound[] = []
  const allEndpoints: SingboxAnyEndpoint[] = []
  /** Only these are offered in proxy groups; auxiliary outbounds are plumbing */
  const selectableTags: string[] = []
  /** The subset of the above worth racing in URLTest. */
  const testableTags: string[] = []

  /** Offer a tag to the proxy groups, keeping it out of URLTest if it would skew the race. */
  function offer(tag: string, type: string | undefined): void {
    selectableTags.push(tag)
    if (!NOT_LATENCY_TESTABLE.has(type ?? '')) {
      testableTags.push(tag)
    }
  }

  /**
   * Adopt entries the sing-box input already carried. They pass through untouched; a
   * string `tag` is all the groups need in order to reference them
   */
  function adopt<T extends { tag: string; type: string }>(entries: unknown[], kind: string, sink: T[]): void {
    for (const [index, entry] of entries.entries()) {
      if (!SingboxTaggedOutbound.safeParse(entry).success) {
        warnings.push(`Skipping sing-box ${kind} at index ${index.toString()}: missing a string "tag"`)
        continue
      }

      const adopted = entry as T
      sink.push(adopted)
      offer(adopted.tag, adopted.type)
    }
  }

  // 1. Convert Clash proxies, skipping (never aborting on) anything unusable.
  const clash = Clash.safeParse(clashInput)
  const proxies = clash.success ? (clash.data.proxies ?? []) : []
  const converter = proxyToOutbound(options.variant)
  for (const [index, entry] of proxies.entries()) {
    const identity = ClashProxyRaw.safeParse(entry)
    if (!identity.success) {
      warnings.push(`Skipping proxy at index ${index.toString()}: ${firstIssue(identity.error)}`)
      continue
    }

    const proxy = identity.data
    const converted = converter.safeParse(entry)
    if (!converted.success) {
      warnings.push(`Skipping proxy "${proxy.name}" (type: ${proxy.type}): ${firstIssue(converted.error)}`)
      continue
    }

    warnings.push(...normalizations(proxy))

    const envelope: ConvertedProxy = converted.data
    applyDomainResolver(envelope, proxy, options)
    allOutbounds.push(...envelope.outbounds)
    allEndpoints.push(...envelope.endpoints)
    offer(envelope.tag, primaryType(envelope))
  }

  // 2. Carry over outbounds and endpoints supplied by the sing-box input.
  const singbox = SingboxConfigSchema.safeParse(singboxInput)
  const {
    outbounds: providedOutbounds = [],
    endpoints: providedEndpoints = [],
    ...restOfSingboxInput
  } = singbox.success ? singbox.data : {}

  adopt(providedOutbounds, 'outbound', allOutbounds)
  adopt(providedEndpoints, 'endpoint', allEndpoints)

  // 3. Build the group outbounds.
  const groups = buildGroupOutbounds(selectableTags, testableTags, options.outbound)
  warnings.push(...groups.warnings)

  // 4. Merge with everything else the sing-box input carried (dns, log, route, …).
  const generated: SingboxConfig = { outbounds: [...groups.outbounds, ...allOutbounds] }
  // Only emitted when WireGuard is actually in play, so ordinary configs stay unchanged.
  if (allEndpoints.length > 0) {
    generated.endpoints = allEndpoints
  }

  return { config: merge(generated, restOfSingboxInput), warnings }
}

function firstIssue(error: z.ZodError): string {
  const issue = error.issues[0]
  if (issue === undefined) {
    return 'invalid proxy'
  }
  return issue.path.length > 0 ? `${issue.path.join('.')}: ${issue.message}` : issue.message
}
