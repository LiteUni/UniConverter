import { convert } from '../../src/convert/convert.ts'
import { TailscalePipeline } from '../../src/converters/tailscale.ts'

describe('tailscale pipeline', () => {
  it('converts to an endpoint with no server address of its own', () => {
    const result = TailscalePipeline.parse({
      type: 'tailscale',
      name: 'ts-01',
      'auth-key': 'tskey-auth-xxx',
      'control-url': 'https://headscale.example.com',
      'state-dir': '/var/lib/ts',
      ephemeral: true,
      hostname: 'my-node',
      'accept-routes': true,
      'exit-node': 'auto:any',
      'exit-node-allow-lan-access': true,
    })

    expect(result).toEqual({
      type: 'tailscale',
      tag: 'ts-01',
      auth_key: 'tskey-auth-xxx',
      control_url: 'https://headscale.example.com',
      state_directory: '/var/lib/ts',
      ephemeral: true,
      hostname: 'my-node',
      accept_routes: true,
      exit_node: 'auto:any',
      exit_node_allow_lan_access: true,
    })
  })

  it('never carries a network field, even with udp disabled', () => {
    const result = TailscalePipeline.parse({ type: 'tailscale', name: 'ts', udp: false })

    expect(result).not.toHaveProperty('network')
  })

  it('lands in the endpoints section and is selectable', () => {
    const { config } = convert({ proxies: [{ type: 'tailscale', name: 'ts' }] })

    expect(config.endpoints?.map(entry => entry.tag)).toEqual(['ts'])
    const selector = config.outbounds!.find(entry => entry.type === 'selector')!
    expect(selector.outbounds).toContain('ts')
  })
})
