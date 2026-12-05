import { isHttpUrl } from '../../src/cli/input.ts'

describe('isHttpUrl', () => {
  it.each(['https://example.com/c.yaml', 'http://example.com', 'HTTP://EXAMPLE.COM'])('accepts %s', input => {
    expect(isHttpUrl(input)).toBe(true)
  })

  it.each(['./tests/fixtures/clash.yaml', '/abs/path.yaml', 'ftp://example.com', 'C:\\win\\path.yaml', 'not a url'])(
    'rejects %s',
    input => {
      expect(isHttpUrl(input)).toBe(false)
    },
  )
})
