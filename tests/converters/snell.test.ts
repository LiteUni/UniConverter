import { SnellPipeline } from '../../src/converters/snell.ts'

describe('snell pipeline', () => {
  const base = { type: 'snell' as const, name: 'snell-01', server: '1.2.3.4', port: 443, psk: 'secret' }

  it('converts version 4', () => {
    const result = SnellPipeline.parse({ ...base, version: 4, reuse: true })

    expect(result).toEqual({
      type: 'snell',
      tag: 'snell-01',
      server: '1.2.3.4',
      server_port: 443,
      version: 4,
      psk: 'secret',
      reuse: true,
    })
  })

  // sing-box implements versions 4 and 6; mihomo speaks 1-5, so only 4 overlaps.
  it.each([1, 2, 3, 5])('reports version %i as unsupported', version => {
    const result = SnellPipeline.safeParse({ ...base, version })

    expect(result.success).toBe(false)
    expect(result.error?.issues[0]?.message).toContain('Snell versions 4 and 6')
  })

  it.each(['http', 'tls'])('carries the %s obfs mode through', mode => {
    const result = SnellPipeline.parse({ ...base, version: 4, 'obfs-opts': { mode, host: 'bing.com' } })

    expect(result.obfs_mode).toBe(mode)
    expect(result.obfs_host).toBe('bing.com')
  })

  it('reports an obfs mode sing-box cannot express', () => {
    const result = SnellPipeline.safeParse({ ...base, version: 4, 'obfs-opts': { mode: 'shadow-tls' } })

    expect(result.success).toBe(false)
    expect(result.error?.issues[0]?.message).toContain('obfs mode "shadow-tls"')
  })
})
