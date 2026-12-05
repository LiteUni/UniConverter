import type { Options } from '../../src/convert/options.ts'
import type { SingboxConfig } from '../../src/schemas/singbox/config.ts'
import { convert } from '../../src/convert/convert.ts'
import { main } from '../../src/index.ts'
import { captureStreams } from '../fixtures/streams.ts'

afterEach(() => vi.restoreAllMocks())

/** Node names in the shape a subscription checker produces: exit region, then pipe tags. */
function checked(name: string, server = '198.51.100.1'): Record<string, unknown> {
  return { name, type: 'ss', server, port: 8388, cipher: 'aes-256-gcm', password: 'pw' }
}

const hongKong = checked('🇭🇰HK¹⁺_1|12.3MB/s|GPT⁺|YT|NF|0%')
const japan = checked('🇯🇵JP²_1|8.1MB/s|YT-JP')
const unitedStates = checked('🇺🇸US¹-HK⁰_1|3.4MB/s|GPT⁺')

interface Group {
  type: string
  tag: string
  outbounds: string[]
  default?: string
}

function groupsOf(config: SingboxConfig): Group[] {
  return config.outbounds!.filter(
    (outbound): outbound is Group & typeof outbound =>
      'outbounds' in outbound && (outbound.type === 'urltest' || outbound.type === 'selector'),
  )
}

function groupNamed(config: SingboxConfig, tag: string): Group | undefined {
  return groupsOf(config).find(group => group.tag === tag)
}

function withGroups(proxies: Record<string, unknown>[], ...specs: [string, string][]): SingboxConfig {
  const options: Options = {
    outbound: { group: specs.map(([tag, pattern]) => ({ tag, match: new RegExp(pattern) })) },
  }
  return convert({ proxies }, {}, options).config
}

describe('proxy groups', () => {
  it('emits a selector over its own urltest and the matching outbounds, in input order', () => {
    const config = withGroups([hongKong, japan, unitedStates], ['hk', '(?<!-)\\bHK\\b'])

    expect(groupNamed(config, 'hk')).toEqual({
      type: 'selector',
      tag: 'hk',
      outbounds: ['urltest-hk', hongKong['name']],
      default: 'urltest-hk',
    })
    expect(groupNamed(config, 'urltest-hk')).toEqual({
      type: 'urltest',
      tag: 'urltest-hk',
      outbounds: [hongKong['name']],
    })
  })

  // The whole point of the `(?<!-)` guard: `US¹-HK⁰` names an exit-side CDN location, and
  // `|IN-JP` (from --outbound-entry-geo-db) names an entry. Neither is the node's region.
  it('does not mistake a hyphenated qualifier for the exit region', () => {
    const relay = checked('🇸🇬SG¹-JP⁰_1|5.0MB/s|IN-JP')
    const config = withGroups([japan, relay], ['jp', '(?<!-)\\bJP\\b'])

    expect(groupNamed(config, 'urltest-jp')!.outbounds).toEqual([japan['name']])
  })

  it('degrades an unmatched group to a selector aliasing urltest rather than dropping it', () => {
    // Route rules reference groups by tag, so a vanished group breaks `sing-box check`,
    // and sing-box rejects a group with an empty member list.
    const config = withGroups([hongKong], ['netflix', '__nomatch__'])

    expect(groupNamed(config, 'netflix')).toEqual({
      type: 'selector',
      tag: 'netflix',
      outbounds: ['urltest-proxy'],
      default: 'urltest-proxy',
    })
    expect(groupNamed(config, 'urltest-netflix')).toBeUndefined()
  })

  it('keeps groups out of the proxy selector', () => {
    const config = withGroups([hongKong, japan], ['hk', '\\bHK\\b'], ['jp', '\\bJP\\b'])

    expect(groupNamed(config, 'proxy')!.outbounds).toEqual(['urltest-proxy', hongKong['name'], japan['name']])
  })

  // A group is a race between races, which would distort the latency comparison the same
  // way `direct` would.
  it('keeps groups out of urltest-proxy', () => {
    const config = withGroups([hongKong, japan], ['hk', '\\bHK\\b'])

    expect(groupNamed(config, 'urltest-proxy')!.outbounds).toEqual([hongKong['name'], japan['name']])
  })

  it('emits nothing extra when no group is requested', () => {
    const config = convert({ proxies: [hongKong] }, {}, {}).config

    expect(groupsOf(config).map(group => group.tag)).toEqual(['proxy', 'urltest-proxy'])
  })

  it('matches sing-box outbounds adopted from a sing-box input', () => {
    const options: Options = { outbound: { group: [{ tag: 'self', match: /^anytls-wap/ }] } }
    const config = convert(
      { proxies: [hongKong] },
      { outbounds: [{ type: 'anytls', tag: 'anytls-wap-v4' }] },
      options,
    ).config

    expect(groupNamed(config, 'urltest-self')!.outbounds).toEqual(['anytls-wap-v4'])
  })

  it.each([
    ['a node', 'hk', [checked('hk')]],
    ['urltest-proxy', 'urltest-proxy', [hongKong]],
    ['the selector', 'proxy', [hongKong]],
  ])('rejects a group tag colliding with %s', (_what, tag, proxies) => {
    expect(() => withGroups(proxies, [tag, '\\bHK\\b'])).toThrow(`Group tag "${tag}" collides`)
  })

  it('rejects a group whose urltest tag collides with a node', () => {
    expect(() => withGroups([checked('urltest-hk')], ['hk', '\\bHK\\b'])).toThrow('Group tag "urltest-hk" collides')
  })

  it('rejects a group tag colliding with a custom selector tag', () => {
    const options: Options = {
      outbound: {
        group: [{ tag: 'streaming', match: /HK/ }],
        selector: { tag: ['streaming'] },
      },
    }
    expect(() => convert({ proxies: [hongKong] }, {}, options)).toThrow('collides')
  })

  it('rejects a duplicate tag', () => {
    expect(() => withGroups([hongKong], ['hk', 'HK'], ['hk', 'HKG'])).toThrow('Group tag "hk" collides')
  })
})

describe('urltest membership', () => {
  const proxies = [
    { name: 'real-ss', type: 'ss', server: '1.2.3.4', port: 8388, cipher: 'aes-256-gcm', password: 'p' },
    { name: 'direct-out', type: 'direct' },
    { name: 'blocked', type: 'reject' },
  ]

  it('keeps direct and block selectable but out of the latency race', () => {
    const { config } = convert({ proxies })

    const selector = config.outbounds!.find(entry => entry.type === 'selector')!
    const urltest = config.outbounds!.find(entry => entry.type === 'urltest')!

    expect(selector.outbounds).toEqual(['urltest-proxy', 'real-ss', 'direct-out', 'blocked'])
    // direct always wins a latency race and block always loses it, so neither belongs here.
    expect(urltest.outbounds).toEqual(['real-ss'])
  })

  it('falls back to every outbound rather than emitting an empty URLTest group', () => {
    const { config } = convert({ proxies: [{ name: 'direct-out', type: 'direct' }] })

    const urltest = config.outbounds!.find(entry => entry.type === 'urltest')!
    expect(urltest.outbounds).toEqual(['direct-out'])
  })
})

const proxy = { name: 'ss-01', type: 'ss', server: '1.2.3.4', port: 8388, cipher: 'aes-256-gcm', password: 'pw' }
const warpEndpoint = { outbounds: [], endpoints: [{ type: 'wireguard', tag: 'warp' }] }

function group(config: SingboxConfig, tag: string): { outbounds: string[] } {
  const outbound = config.outbounds!.find(outbound => outbound.tag === tag)
  if (!outbound || !('outbounds' in outbound)) throw new Error(`No group named ${tag}`)
  return outbound
}

describe('--outbound-no-urltest', () => {
  const options: Options = { outbound: { noUrltest: ['warp'] } }

  it('keeps an excluded tag selectable but out of the race', () => {
    const { config, warnings } = convert({ proxies: [proxy] }, warpEndpoint, options)

    expect(group(config, 'proxy').outbounds).toContain('warp')
    expect(group(config, 'urltest-proxy').outbounds).not.toContain('warp')
    expect(group(config, 'urltest-proxy').outbounds).toContain('ss-01')
    expect(warnings).toEqual([])
  })

  // Without the flag a WireGuard endpoint races like any other outbound, which is the
  // behaviour every other conversion depends on.
  it('races it by default', () => {
    const { config } = convert({ proxies: [proxy] }, warpEndpoint, {})

    expect(group(config, 'urltest-proxy').outbounds).toContain('warp')
  })

  // "Not latency-testable" is a property of the outbound, so a named group honours it too.
  it('excludes it from a named group race as well, keeping it selectable there', () => {
    const { config } = convert({ proxies: [proxy] }, warpEndpoint, {
      outbound: { ...options.outbound, group: [{ tag: 'cf', match: /warp|ss/ }] },
    })

    expect(group(config, 'urltest-cf').outbounds).toEqual(['ss-01'])
    expect(group(config, 'cf').outbounds).toEqual(['urltest-cf', 'ss-01', 'warp'])
  })

  it('falls back to urltest-proxy when the exclusion leaves a group nothing to race', () => {
    const { config } = convert({ proxies: [proxy] }, warpEndpoint, {
      outbound: { ...options.outbound, group: [{ tag: 'cf', match: /warp/ }] },
    })

    expect(config.outbounds!.find(outbound => outbound.tag === 'urltest-cf')).toBeUndefined()
    expect(group(config, 'cf').outbounds).toEqual(['urltest-proxy', 'warp'])
  })

  // A typo would otherwise be invisible: the tag simply never matches anything.
  it('warns about a tag that names no outbound', () => {
    const { warnings } = convert({ proxies: [proxy] }, {}, { outbound: { noUrltest: ['wrap'] } })

    expect(warnings).toEqual(['No outbound named "wrap" to exclude from URLTest'])
  })

  it.each([
    ['--outbound-no-urltest', 'test-ss,missing'],
    ['--outbound-no-urltest', 'test-ss', '--outbound-no-urltest', 'missing'],
  ])('parses exclusions from %j', async (...flags) => {
    const { stdout, stderr } = captureStreams()
    const code = await main(['convert', 'tests/fixtures/clash.yaml', ...flags])
    expect(code).toBe(0)
    expect(stderr.join('')).toContain('No outbound named "missing"')
    const config = JSON.parse(stdout.join('')) as SingboxConfig
    expect(group(config, 'proxy').outbounds).toContain('test-ss')
    expect(group(config, 'urltest-proxy').outbounds).toEqual(['test-vmess'])
  })
})
