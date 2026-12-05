import { DirectPipeline } from '../../src/converters/direct.ts'

describe('direct pipeline', () => {
  it('converts a direct proxy, which carries no server or port', () => {
    const result = DirectPipeline.parse({ type: 'direct', name: 'direct-out' })

    expect(result).toEqual({ type: 'direct', tag: 'direct-out' })
  })

  it('carries dial fields through, but never a network field', () => {
    const result = DirectPipeline.parse({
      type: 'direct',
      name: 'direct-out',
      'interface-name': 'en0',
      'routing-mark': 100,
      udp: false,
    })

    expect(result.bind_interface).toBe('en0')
    expect(result.routing_mark).toBe(100)
    // The direct outbound has no `network` field; sing-box rejects unknown keys.
    expect(result).not.toHaveProperty('network')
  })
})
