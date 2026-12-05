import { merge } from '../src/object.ts'

describe('merge()', () => {
  // `deepmerge` throws on an empty argument list, which the CLI hits whenever it is given
  // only sing-box inputs and no Clash ones.
  it('returns an empty object when given nothing to merge', () => {
    expect(merge()).toEqual({})
    expect(merge({}, {})).toEqual({})
  })

  // The three deepmerge defaults the conversion relies on: a sing-box input supplies whole
  // sections that the generated config is folded into, so nesting must merge, `outbounds`
  // lists must concatenate rather than replace, and a later input must win a scalar clash.
  it('deep merges nested objects', () => {
    expect(merge({ a: { x: 1 } }, { a: { y: 2 } })).toEqual({ a: { x: 1, y: 2 } })
  })

  it('concatenates arrays', () => {
    expect(merge({ a: [1] }, { a: [2] })).toEqual({ a: [1, 2] })
  })

  it('later values override earlier values for same key', () => {
    expect(merge({ a: 1 }, { a: 2 })).toEqual({ a: 2 })
  })
})
