import type { ClashProxySSH } from '../../src/schemas/clash/ssh.ts'
import type { ProxyOutboundWithResolver } from '../fixtures/conversion.ts'
import type { z } from 'zod'
import { SSHPipeline } from '../../src/converters/ssh.ts'
import { parseConvert } from '../fixtures/conversion.ts'
import { minimalSSHProxy, fullSSHProxy } from '../fixtures/proxies.ts'

type SSHProxy = z.infer<typeof ClashProxySSH>

function makeSSHProxy(overrides: Partial<SSHProxy> = {}): SSHProxy {
  return {
    name: 'test-ssh',
    server: '1.2.3.4',
    port: 22,
    type: 'ssh',
    username: 'root',
    ...overrides,
  }
}

describe('ssh pipeline', () => {
  it('converts basic fields: username → user, name → tag', () => {
    const result = SSHPipeline.parse(makeSSHProxy())
    expect(result).toEqual({
      type: 'ssh',
      tag: 'test-ssh',
      server: '1.2.3.4',
      server_port: 22,
      user: 'root',
    })
  })

  it('includes optional password', () => {
    const result = SSHPipeline.parse(makeSSHProxy({ password: 'secret' }))
    expect(result.password).toBe('secret')
  })

  it('does not include password when undefined', () => {
    const result = SSHPipeline.parse(makeSSHProxy())
    expect(result.password).toBeUndefined()
  })

  it('maps private-key to private_key', () => {
    const result = SSHPipeline.parse(makeSSHProxy({ 'private-key': '-----BEGIN OPENSSH PRIVATE KEY-----' }))
    expect(result.private_key).toBe('-----BEGIN OPENSSH PRIVATE KEY-----')
  })

  it('maps private-key-passphrase to private_key_passphrase', () => {
    const result = SSHPipeline.parse(makeSSHProxy({ 'private-key-passphrase': 'my-passphrase' }))
    expect(result.private_key_passphrase).toBe('my-passphrase')
  })

  it('maps host-key to host_key', () => {
    const hostKeys = ['ssh-rsa AAAA...']
    const result = SSHPipeline.parse(makeSSHProxy({ 'host-key': hostKeys }))
    expect(result.host_key).toEqual(hostKeys)
  })

  it('maps host-key-algorithms to host_key_algorithms', () => {
    const algorithms = ['ssh-rsa', 'ssh-ed25519']
    const result = SSHPipeline.parse(makeSSHProxy({ 'host-key-algorithms': algorithms }))
    expect(result.host_key_algorithms).toEqual(algorithms)
  })

  it('maps interface-name to bind_interface', () => {
    const result = SSHPipeline.parse(makeSSHProxy({ 'interface-name': 'eth0' }))
    expect(result.bind_interface).toBe('eth0')
  })

  it('maps routing-mark to routing_mark', () => {
    const result = SSHPipeline.parse(makeSSHProxy({ 'routing-mark': 100 }))
    expect(result.routing_mark).toBe(100)
  })

  it('maps tfo to tcp_fast_open', () => {
    const result = SSHPipeline.parse(makeSSHProxy({ tfo: true }))
    expect(result.tcp_fast_open).toBe(true)
  })

  it('maps mptcp to tcp_multi_path', () => {
    const result = SSHPipeline.parse(makeSSHProxy({ mptcp: true }))
    expect(result.tcp_multi_path).toBe(true)
  })

  it('maps dialer-proxy to detour', () => {
    const result = SSHPipeline.parse(makeSSHProxy({ 'dialer-proxy': 'proxy-chain' }))
    expect(result.detour).toBe('proxy-chain')
  })
})

describe('ssh conversion', () => {
  it('converts minimal ssh proxy', () => {
    const clash = { proxies: [minimalSSHProxy] }
    const result = parseConvert(clash)
    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'ssh-01') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('ssh')
    expect(proxyOut!['server']).toBe('198.51.100.7')
    expect(proxyOut!['server_port']).toBe(22)
    expect(proxyOut!['user']).toBe('root')
  })

  it('converts full ssh proxy with optional fields', () => {
    const clash = { proxies: [fullSSHProxy] }
    const result = parseConvert(clash)
    const proxyOut = result.outbounds!.find((o: { tag: string }) => o.tag === 'ssh-02') as
      | ProxyOutboundWithResolver
      | undefined
    expect(proxyOut).toBeDefined()
    expect(proxyOut!.type).toBe('ssh')
    expect(proxyOut!['server']).toBe('203.0.113.70')
    expect(proxyOut!['server_port']).toBe(2222)
    expect(proxyOut!['user']).toBe('admin')
    expect(proxyOut!['password']).toBe('ssh-password')
    expect(proxyOut!['private_key']).toBeDefined()
  })
})
