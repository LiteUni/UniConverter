import { GroupSpec } from '../../src/cli/group-spec.ts'

describe('--outbound-group parsing', () => {
  function specs(...entries: string[]): { tag: string; match: RegExp }[] {
    return entries.map(entry => GroupSpec.parse(entry))
  }

  it('splits on the first "=" so a pattern may contain one', () => {
    const [spec] = specs('ai=GPT(?=⁺)')

    expect(spec!.tag).toBe('ai')
    expect(spec!.match.source).toBe('GPT(?=⁺)')
  })

  // `RegExp.prototype.test` advances `lastIndex` on a /g/ regex, so a reused instance would
  // match every other candidate. Compiling without flags rules that out.
  it('compiles patterns without flags', () => {
    expect(specs('hk=HK')[0]!.match.flags).toBe('')
  })

  it.each([
    ['no separator', 'hk'],
    ['an empty tag', '=HK'],
    ['an empty pattern', 'hk='],
  ])('rejects %s', (_what, entry) => {
    const parsed = GroupSpec.safeParse(entry)

    expect(parsed.success).toBe(false)
    expect(parsed.error!.issues[0]!.message).toBe('must look like "tag=regex"')
  })

  it('rejects an uncompilable pattern', () => {
    expect(GroupSpec.safeParse('hk=[unterminated').error!.issues[0]!.message).toMatch(/^invalid regex: .+/)
  })
})
