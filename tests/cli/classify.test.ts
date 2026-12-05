import { classifyInputs } from '../../src/cli/classify.ts'

describe('classifyInputs', () => {
  it('routes a document with proxies to Clash', () => {
    const value = { proxies: [] }
    expect(classifyInputs([{ source: 'a.yaml', value }])).toEqual({ clash: [value], singbox: [] })
  })

  it.each(['log', 'dns', 'inbounds', 'outbounds', 'route'])('routes a document with %s to sing-box', key => {
    const value = { [key]: {} }
    expect(classifyInputs([{ source: 'a.json', value }])).toEqual({ clash: [], singbox: [value] })
  })

  it('rejects a document that is neither, instead of silently treating it as Clash', () => {
    expect(() => classifyInputs([{ source: 'mystery.yaml', value: { something: 1 } }])).toThrow(
      /mystery\.yaml is neither/,
    )
  })
})
