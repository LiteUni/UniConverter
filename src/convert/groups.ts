import type { SingboxOutboundURLTest } from '../schemas/singbox/groups.ts'
import type { Options } from './options.ts'
import type { z } from 'zod'
import { SingboxOutboundSelector } from '../schemas/singbox/groups.ts'

type GroupOutbound = z.infer<typeof SingboxOutboundURLTest> | z.infer<typeof SingboxOutboundSelector>

export function buildGroupOutbounds(
  selectableTags: string[],
  testableTags: string[],
  outboundOptions: Options['outbound'],
): { outbounds: GroupOutbound[]; warnings: string[] } {
  const warnings: string[] = []
  const excluded = new Set(outboundOptions?.noUrltest ?? [])
  for (const tag of excluded) {
    if (!selectableTags.includes(tag)) {
      warnings.push(`No outbound named "${tag}" to exclude from URLTest`)
    }
  }
  const raceableTags = testableTags.filter(tag => !excluded.has(tag))

  const urltest: z.infer<typeof SingboxOutboundURLTest> = {
    type: 'urltest',
    tag: 'urltest-proxy',
    // Falling back keeps a direct-only config from producing an empty URLTest group.
    outbounds: raceableTags.length > 0 ? raceableTags : selectableTags,
  }

  const selectorTags = outboundOptions?.selector?.tag ?? ['proxy']
  const groups = buildGroups(outboundOptions?.group ?? [], selectableTags, raceableTags, urltest.tag, selectorTags)

  const selectorTemplate: z.infer<typeof SingboxOutboundSelector> = {
    type: 'selector',
    tag: 'proxy',
    outbounds: [urltest.tag, ...selectableTags],
    default: urltest.tag,
  }

  const selectorDefault = outboundOptions?.selector?.default
  if (selectorDefault !== undefined) {
    const target = selectableTags.at(selectorDefault)
    if (target === undefined) {
      throw new Error(
        `Invalid outbound ordinal number ${selectorDefault.toString()}: there are ${selectableTags.length.toString()} outbound(s)`,
      )
    }
    selectorTemplate.default = target
  }

  const selectors = selectorTags.map(tag => SingboxOutboundSelector.parse({ ...selectorTemplate, tag }))

  return { outbounds: [...selectors, urltest, ...groups], warnings }
}

/**
 * Turn `tag=regex` specifications into a selector `tag` over its own `urltest-<tag>` and the matching nodes.
 *
 * A group whose regex matches nothing still has to be emitted. Route rules reference these
 * groups by tag, so dropping one would leave a rule pointing at an outbound that is not
 * there, and sing-box rejects both that and a group with an empty `outbounds`. The empty
 * case therefore degrades to a selector aliasing the global URLTest, which is what you would
 * have fallen back to anyway.
 */
function buildGroups(
  specs: NonNullable<NonNullable<Options['outbound']>['group']>,
  selectableTags: string[],
  raceableTags: string[],
  urltestTag: string,
  selectorTags: string[],
): GroupOutbound[] {
  if (specs.length === 0) {
    return []
  }

  // A duplicate tag makes sing-box reject the whole config, and the culprit is far from
  // obvious in a merged file, so name it here instead.
  const taken = new Set([...selectableTags, urltestTag, ...selectorTags])
  for (const { tag } of specs) {
    for (const candidate of [tag, `urltest-${tag}`]) {
      if (taken.has(candidate)) {
        throw new Error(`Group tag "${candidate}" collides with an existing outbound of that name`)
      }
      taken.add(candidate)
    }
  }

  // "Keep this out of URLTest" is a property of the outbound, so it holds in a named group's race too
  return specs.flatMap(({ tag, match }): GroupOutbound[] => {
    const members = selectableTags.filter(candidate => match.test(candidate))
    const racers = raceableTags.filter(candidate => match.test(candidate))
    const race: GroupOutbound[] =
      racers.length > 0 ? [{ type: 'urltest', tag: `urltest-${tag}`, outbounds: racers }] : []
    const fallback = race[0]?.tag ?? urltestTag
    return [{ type: 'selector', tag, outbounds: [fallback, ...members], default: fallback }, ...race]
  })
}
