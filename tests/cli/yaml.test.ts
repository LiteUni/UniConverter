import { z } from 'zod'
import { parseDocument } from '../../src/cli/input.ts'
import { parseYaml } from '../../src/cli/yaml.ts'
import { convert } from '../../src/convert/convert.ts'
import { ProxyToOutbound, proxyToOutbound } from '../../src/converters/index.ts'
import { ClashProxyRaw, clashProxySchema } from '../../src/schemas/clash/config.ts'

function parseClashYaml(content: string): { proxies: Record<string, unknown>[] } {
  return parseDocument(content, 'clash.yaml') as { proxies: Record<string, unknown>[] }
}

function unwrapPipeline(schema: z.core.$ZodType): z.core.$ZodType {
  let current = schema
  while (current instanceof z.ZodPipe) {
    current = current.in
  }
  return current
}

describe('parseYaml / clash scalar preservation', () => {
  it.each(['285e9206', '285e10', '01234567', '0x12ab', '12345678'])(
    'preserves unquoted VLESS reality-opts.short-id "%s" through convert()',
    shortId => {
      const parsed = parseDocument(
        `proxies:
  - name: vless-node
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 393ec976-a143-4a2f-a168-0631019d72fe
    tls: true
    servername: example.com
    flow: xtls-rprx-vision
    reality-opts:
      public-key: b6Wt3vFPzVXXDLzDbwwx5lns9FXowjMk9pZDa2o6ayI
      short-id: ${shortId}
`,
        'clash.yaml',
      )
      const { config, warnings } = convert(parsed)

      expect(warnings).toEqual([])
      const outbound = config.outbounds!.find(entry => entry.tag === 'vless-node')
      expect(outbound).toMatchObject({
        type: 'vless',
        tls: {
          reality: {
            enabled: true,
            short_id: shortId,
          },
        },
      })
    },
  )

  it('preserves top-level unquoted numeric, boolean, and unsafe-integer string fields', () => {
    const parsed = parseClashYaml(`proxies:
  - name: 12345
    type: trojan
    server: 1.2.3.4
    port: 443
    password: 001234
  - name: bool-pass
    type: trojan
    server: 1.2.3.4
    port: 443
    password: true
  - name: big-pass
    type: trojan
    server: 1.2.3.4
    port: 443
    password: 12345678901234567890
`)

    expect(parsed.proxies[0]).toMatchObject({ name: '12345', port: 443, password: '001234' })
    expect(parsed.proxies[1]).toMatchObject({ password: 'true' })
    expect(parsed.proxies[2]).toMatchObject({ password: '12345678901234567890' })
  })

  it('preserves unquoted numeric strings in Hysteria2 up, down, and ports', () => {
    const parsed = parseDocument(
      `proxies:
  - name: hy2
    type: hysteria2
    server: 1.2.3.4
    port: 443
    password: pass
    up: 100
    down: 200
    ports: 443
`,
      'clash.yaml',
    )
    const { config, warnings } = convert(parsed)

    expect(warnings).toEqual([])
    const outbound = config.outbounds!.find(entry => entry.tag === 'hy2')
    expect(outbound).toMatchObject({
      type: 'hysteria2',
      up_mbps: 100,
      down_mbps: 200,
      server_ports: ['443:443'],
    })
  })

  it('preserves strings inside records, string arrays, and WireGuard union fields', () => {
    const parsed = parseClashYaml(`proxies:
  - name: vless-ws
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 393ec976-a143-4a2f-a168-0631019d72fe
    ws-opts:
      path: /ws
      headers:
        0123: 0456
    h2-opts:
      host:
        - 0123
  - name: wg-b64
    type: wireguard
    server: 1.2.3.4
    port: 51820
    ip: 10.0.0.2
    private-key: cHJpdmF0ZS1rZXk=
    public-key: cHVibGljLWtleQ==
    reserved: 0123
  - name: wg-bytes
    type: wireguard
    server: 1.2.3.4
    port: 51820
    ip: 10.0.0.2
    private-key: cHJpdmF0ZS1rZXk=
    public-key: cHVibGljLWtleQ==
    reserved: [1, 2, 3]
`)

    expect(parsed.proxies[0]).toMatchObject({
      'ws-opts': { headers: { '0123': '0456' } },
      'h2-opts': { host: ['0123'] },
    })

    const { config, warnings } = convert(parsed)
    expect(warnings).toEqual([])
    expect(config.endpoints).toMatchObject([
      { tag: 'wg-b64', peers: [{ reserved: [211, 93, 183] }] },
      { tag: 'wg-bytes', peers: [{ reserved: [1, 2, 3] }] },
    ])
  })

  it('preserves base string fields on unknown proxy types via ClashProxyRaw', () => {
    const parsed = parseClashYaml(`proxies:
  - name: 007
    type: zerotier
    server: 1.2.3.4
    port: 443
`)

    expect(parsed.proxies[0]).toMatchObject({ name: '007', type: 'zerotier', port: 443 })
  })

  it('preserves unquoted numeric strings on mieru, sudoku, and wireguard amnezia-wg-option fields', () => {
    const parsed = parseClashYaml(`proxies:
  - name: mieru-node
    type: mieru
    server: 1.2.3.4
    port: 8443
    transport: TCP
    username: 001
    password: 007
  - name: sudoku-node
    type: sudoku
    server: 1.2.3.4
    port: 8443
    key: 0123
  - name: awg-node
    type: wireguard
    private-key: cHJpdmF0ZS1rZXk=
    public-key: cHVibGljLWtleQ==
    ip: 10.0.0.2
    amnezia-wg-option:
      h1: 1111111
      rekey-after-time: 120
`)

    expect(parsed.proxies[0]).toMatchObject({ username: '001', password: '007' })
    expect(parsed.proxies[1]).toMatchObject({ key: '0123' })
    expect(parsed.proxies[2]).toMatchObject({
      'amnezia-wg-option': { h1: '1111111', 'rekey-after-time': '120' },
    })
  })

  it('keeps numeric, boolean, null, empty, explicitly tagged, and .inf values intact', () => {
    const parsed = parseClashYaml(`proxies:
  - name: invariants
    type: vmess
    server: 1.2.3.4
    port: 443
    uuid: 393ec976-a143-4a2f-a168-0631019d72fe
    alterId: 0
    cipher: auto
    tls: true
    extraInf: .inf
    reality-opts:
      public-key: pubkey
      short-id: null
  - name: empty-and-tagged
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 393ec976-a143-4a2f-a168-0631019d72fe
    reality-opts:
      public-key: pubkey
      short-id:
  - name: explicit-int-tag
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 393ec976-a143-4a2f-a168-0631019d72fe
    reality-opts:
      public-key: pubkey
      short-id: !!int 123
`)

    expect(parsed.proxies[0]).toMatchObject({
      port: 443,
      alterId: 0,
      tls: true,
      extraInf: Infinity,
      'reality-opts': { 'short-id': null },
    })
    expect((parsed.proxies[1]!['reality-opts'] as Record<string, unknown>)['short-id']).toBeNull()
    expect((parsed.proxies[2]!['reality-opts'] as Record<string, unknown>)['short-id']).toBe(123)
  })

  it('handles shared map aliases and scalar aliases split between numeric and string fields', () => {
    const parsed = parseClashYaml(`x-ro: &ro
  public-key: pubkey
  short-id: 285e9206
proxies:
  - name: aliased-map
    type: vless
    server: 1.2.3.4
    port: &sharedPort 443
    uuid: 393ec976-a143-4a2f-a168-0631019d72fe
    reality-opts: *ro
  - name: aliased-scalar
    type: trojan
    server: 1.2.3.4
    port: *sharedPort
    password: *sharedPort
`)

    expect(parsed.proxies[0]).toMatchObject({
      port: 443,
      'reality-opts': { 'public-key': 'pubkey', 'short-id': '285e9206' },
    })
    expect(parsed.proxies[1]).toMatchObject({
      port: 443,
      password: '443',
    })
  })

  it('rejects malformed YAML syntax', () => {
    expect(() => parseYaml('proxies: [unclosed')).toThrow()
    expect(() => parseDocument('proxies: [unclosed', 'bad.yaml')).toThrow(/Could not parse bad\.yaml as JSON or YAML/)
  })

  it.each([
    ['upstream', ProxyToOutbound, 17],
    ['hiddify', proxyToOutbound('hiddify'), 22],
  ] as const)('keeps clashProxySchema registered for every %s protocol', (_, pipeline, count) => {
    const union = unwrapPipeline(pipeline)
    expect(union).toBeInstanceOf(z.ZodUnion)
    const branches = (union as z.ZodUnion).options

    expect(branches).toHaveLength(count)
    for (const branch of branches) {
      const schema = unwrapPipeline(branch)
      expect(schema).toBeInstanceOf(z.ZodObject)
      const shape = (schema as z.ZodObject<Record<string, z.core.$ZodType>>).shape
      const typeLiteral = shape['type']
      expect(typeLiteral).toBeInstanceOf(z.ZodLiteral)
      const protocol = (typeLiteral as z.ZodLiteral<string>).value
      const registered = clashProxySchema(protocol)
      expect(registered).not.toBe(ClashProxyRaw)
      expect(registered).toBe(schema)
    }
  })
})
