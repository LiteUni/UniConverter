import { pickCountry } from '../../src/geo/country-db.ts'

// Shapes taken from a real GeoLite2-Country lookup.
describe('pickCountry()', () => {
  it('prefers country over registered_country where they disagree', () => {
    // 47.242.66.10, an Alibaba Hong Kong address: HK is where traffic enters, US is only
    // where the range is registered.
    expect(pickCountry({ country: { iso_code: 'HK' }, registered_country: { iso_code: 'US' } } as never)).toBe('HK')
  })

  it('falls back to registered_country when there is no country', () => {
    // Anycast ranges carry no `country`; 104.16.132.229 (Cloudflare) is registered US,
    // and plenty of entry hosts sit behind those
    expect(pickCountry({ registered_country: { iso_code: 'US' } } as never)).toBe('US')
  })

  it.each([
    ['a miss', null],
    ['a record with neither', {}],
  ])('returns undefined for %s', (_what, found) => {
    expect(pickCountry(found as never)).toBeUndefined()
  })
})
