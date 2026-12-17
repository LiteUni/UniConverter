import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { main } from '../../src/index.ts'
import { captureStreams } from '../fixtures/streams.ts'

const tempDirs: string[] = []

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'clash2sing-box-'))
  tempDirs.push(dir)
  return dir
}

const CLASH_YAML = `proxies:
  - name: test-ss
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: testpassword
`

afterEach(async () => {
  vi.restoreAllMocks()
  await Promise.all(tempDirs.splice(0).map(async dir => rm(dir, { recursive: true, force: true })))
})

async function makeClashInput(): Promise<string> {
  const input = join(await makeTempDir(), 'clash.yaml')
  await writeFile(input, CLASH_YAML)
  return input
}

describe('main', () => {
  it('converts a Clash file to stdout', async () => {
    const input = await makeClashInput()
    const { stdout } = captureStreams()

    const code = await main(['convert', input])

    expect(code).toBe(0)
    const config = JSON.parse(stdout.join('')) as { outbounds: { tag: string }[] }
    expect(config.outbounds.map(outbound => outbound.tag)).toEqual(['proxy', 'urltest-proxy', 'test-ss'])
  })

  // An unpassed multiple flag arrives as `[]`, which `convert` would interpret as no selector
  it.each([
    [
      ['--outbound-selector-tag', 'a,b'],
      ['a', 'b'],
    ],
    [
      ['--outbound-selector-tag', 'a', '--outbound-selector-tag', 'b'],
      ['a', 'b'],
    ],
    [
      ['--outbound-selector-tag', 'a,b', '--outbound-selector-tag', 'c'],
      ['a', 'b', 'c'],
    ],
  ])('accepts --outbound-selector-tag as %j', async (flags, expected) => {
    const input = await makeClashInput()
    const { stdout } = captureStreams()

    const code = await main(['convert', input, ...flags])

    expect(code).toBe(0)
    const config = JSON.parse(stdout.join('')) as { outbounds: { tag: string }[] }
    expect(config.outbounds.map(outbound => outbound.tag).slice(0, expected.length)).toEqual(expected)
  })

  it('writes to the file given by --output', async () => {
    const dir = await makeTempDir()
    const input = join(dir, 'clash.yaml')
    const output = join(dir, 'sing-box.json')
    await writeFile(input, CLASH_YAML)
    captureStreams()

    const code = await main(['convert', input, '-o', output])

    expect(code).toBe(0)
    expect(JSON.parse(await readFile(output, 'utf-8'))).toHaveProperty('outbounds')
  })

  it('prints conversion warnings to stderr, not stdout', async () => {
    const dir = await makeTempDir()
    const input = join(dir, 'clash.yaml')
    await writeFile(
      input,
      `proxies:
  - name: bad-hy
    type: hysteria
    server: 1.2.3.4
    port: 443
    protocol: faketcp
    up: "100"
    down: "200"
${CLASH_YAML.slice('proxies:\n'.length)}`,
    )
    const { stdout, stderr } = captureStreams()

    const code = await main(['convert', input])

    expect(code).toBe(0)
    expect(stderr.join('')).toContain('does not support the Hysteria protocol "faketcp"')
    // The rest of the subscription still converts.
    const config = JSON.parse(stdout.join('')) as { outbounds: { tag: string }[] }
    expect(config.outbounds.map(outbound => outbound.tag)).toContain('test-ss')
  })

  it('converts Hiddify protocols only when --variant hiddify is passed', async () => {
    const dir = await makeTempDir()
    const input = join(dir, 'hiddify.yaml')
    await writeFile(
      input,
      `proxies:
  - name: test-mieru
    type: mieru
    server: 1.2.3.4
    port: 8443
    transport: TCP
    username: alice
    password: secret
${CLASH_YAML.slice('proxies:\n'.length)}`,
    )

    const defaultStreams = captureStreams()
    const defaultCode = await main(['convert', input])
    expect(defaultCode).toBe(0)
    expect(defaultStreams.stderr.join('')).toContain('Skipping proxy "test-mieru"')
    const defaultConfig = JSON.parse(defaultStreams.stdout.join('')) as { outbounds: { tag: string }[] }
    expect(defaultConfig.outbounds.map(outbound => outbound.tag)).not.toContain('test-mieru')

    const hiddifyStreams = captureStreams()
    const hiddifyCode = await main(['convert', input, '--variant', 'hiddify'])
    expect(hiddifyCode).toBe(0)
    expect(hiddifyStreams.stderr.join('')).toBe('')
    const hiddifyConfig = JSON.parse(hiddifyStreams.stdout.join('')) as { outbounds: { tag: string }[] }
    expect(hiddifyConfig.outbounds.map(outbound => outbound.tag)).toContain('test-mieru')
  })
})

describe('failures', () => {
  it('reports a missing input file and exits non-zero', async () => {
    const input = join(await makeTempDir(), 'nope.yaml')
    const { stderr } = captureStreams()
    const code = await main(['convert', input])

    expect(code).toBe(1)
    expect(stderr.join('')).toContain('ENOENT')
    expect(stderr.join('')).toContain(input)
  })

  it('rejects a non-numeric --outbound-selector-default instead of silently using index 0', async () => {
    const input = await makeClashInput()

    const { stderr } = captureStreams()
    const code = await main(['convert', input, '--outbound-selector-default', 'abc'])

    expect(code).toBe(2)
    expect(stderr.join('')).toContain("invalid value 'abc' for '--outbound-selector-default'")
  })

  it('rejects an unknown flag instead of silently ignoring the typo', async () => {
    const input = await makeClashInput()

    const { stderr } = captureStreams()
    const code = await main(['convert', input, '--outbund-selector-tag', 'proxy'])

    expect(code).toBe(2)
    expect(stderr.join('')).toContain("'--outbund-selector-tag'")
  })

  it.each(['--outbound-selector-default', '--outbound-domainresolver-tag', '--output'])(
    'rejects a value-less %s',
    async flag => {
      const input = await makeClashInput()

      const { stderr } = captureStreams()
      const code = await main(['convert', input, flag])

      expect(code).toBe(2)
      expect(stderr.join('')).toContain(`option '${flag}' requires a value`)
    },
  )

  it('rejects an explicitly empty output', async () => {
    const { stderr } = captureStreams()
    const code = await main(['convert', 'input.yaml', '--output', ''])

    expect(code).toBe(2)
    expect(stderr.join('')).toContain('expected a non-empty string')
  })

  it('rejects an empty comma-separated selector tag', async () => {
    const { stderr } = captureStreams()
    const code = await main(['convert', 'input.yaml', '--outbound-selector-tag', 'a,,b'])

    expect(code).toBe(2)
    expect(stderr.join('')).toContain('expected a non-empty string')
  })

  it('suggests the closest command for a mistyped one', async () => {
    const { stderr } = captureStreams()
    const code = await main(['convrt'])

    expect(code).toBe(2)
    expect(stderr.join('')).toContain("'convert'")
  })

  it('rejects an unknown --variant value', async () => {
    const input = await makeClashInput()
    const { stderr } = captureStreams()
    const code = await main(['convert', input, '--variant', 'unknown'])

    expect(code).toBe(2)
    expect(stderr.join('')).toContain("'--variant'")
  })
})
