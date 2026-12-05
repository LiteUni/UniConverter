import { RejectPipeline } from '../../src/converters/reject.ts'

describe('reject pipeline', () => {
  it('converts to a block outbound, which takes no fields', () => {
    // Dial options are accepted for leniency but deliberately not carried over.
    const result = RejectPipeline.parse({ type: 'reject', name: 'blocked', 'interface-name': 'en0' })

    expect(result).toEqual({ type: 'block', tag: 'blocked' })
  })
})
