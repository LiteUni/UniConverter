import { convert } from '../../src/convert/convert.ts'

describe('normalizations', () => {
  it('warns when a non-standard VLESS flow is normalized', () => {
    const { warnings } = convert({
      proxies: [
        {
          name: 'vless-flow',
          type: 'vless',
          server: '1.2.3.4',
          port: 443,
          uuid: 'aaaaaaaa-bbbb-cccc-dddd-111111111111',
          flow: 'xtls-rprx-direct',
        },
      ],
    })

    expect(warnings).toEqual(['Normalized VLESS flow "xtls-rprx-direct" to "xtls-rprx-vision" for proxy "vless-flow"'])
  })
})
