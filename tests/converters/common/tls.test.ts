import type { ClashProxyBaseTLS } from '../../../src/schemas/clash/common/tls.ts'
import type { z } from 'zod'
import { certificateSha256, convertTls } from '../../../src/converters/common/tls.ts'

type TLSProxy = z.infer<typeof ClashProxyBaseTLS>
function makeTLSProxy(overrides: Partial<TLSProxy> = {}): TLSProxy {
  return {
    name: 'test',
    server: 'example.com',
    port: 443,
    ...overrides,
  }
}

describe('convertTls', () => {
  it('returns { enabled: true } with minimal input', () => {
    const result = convertTls(makeTLSProxy())
    expect(result).toEqual({ enabled: true })
  })

  it('maps alpn array correctly', () => {
    const result = convertTls(makeTLSProxy({ alpn: ['h2', 'http/1.1'] }))
    expect(result).toEqual({ enabled: true, alpn: ['h2', 'http/1.1'] })
  })

  it('maps servername to server_name', () => {
    const result = convertTls(makeTLSProxy({ servername: 'custom.example.com' }))
    expect(result).toEqual({ enabled: true, server_name: 'custom.example.com' })
  })

  it('maps sni to server_name', () => {
    const result = convertTls(makeTLSProxy({ sni: 'sni.example.com' }))
    expect(result).toEqual({ enabled: true, server_name: 'sni.example.com' })
  })

  it('sni overrides servername when both present', () => {
    const result = convertTls(
      makeTLSProxy({
        servername: 'servername.example.com',
        sni: 'sni.example.com',
      }),
    )
    expect(result).toEqual({ enabled: true, server_name: 'sni.example.com' })
  })

  it('maps skip-cert-verify: true to insecure: true', () => {
    const result = convertTls(makeTLSProxy({ 'skip-cert-verify': true }))
    expect(result).toEqual({ enabled: true, insecure: true })
  })

  it('does not set insecure when skip-cert-verify is false', () => {
    const result = convertTls(makeTLSProxy({ 'skip-cert-verify': false }))
    expect(result).toEqual({ enabled: true })
    expect(result.insecure).toBeUndefined()
  })

  it('maps certificate and private-key onto the client pair, split into lines', () => {
    const result = convertTls(
      makeTLSProxy({
        certificate: '-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----',
        'private-key': '-----BEGIN PRIVATE KEY-----\nxyz\n-----END PRIVATE KEY-----',
      }),
    )
    expect(result).toEqual({
      enabled: true,
      client_certificate: ['-----BEGIN CERTIFICATE-----', 'abc', '-----END CERTIFICATE-----'],
      client_key: ['-----BEGIN PRIVATE KEY-----', 'xyz', '-----END PRIVATE KEY-----'],
    })
  })

  it('emits neither half of the client pair when only one is given', () => {
    const certificateOnly = convertTls(makeTLSProxy({ certificate: 'cert' }))
    const keyOnly = convertTls(makeTLSProxy({ 'private-key': 'key' }))
    expect(certificateOnly).toEqual({ enabled: true })
    expect(keyOnly).toEqual({ enabled: true })
  })

  // `fingerprint` pins a certificate; only `client-fingerprint` names a browser.
  it('routes fingerprint into certificate_sha256 rather than utls', () => {
    const result = convertTls(
      makeTLSProxy({ fingerprint: '7EA15B96CE1E4D4C76CBF48EE86EA7CCA09653BE4E982C054C56DA347B0B9738' }),
    )
    expect(result).toEqual({ enabled: true, certificate_sha256: ['fqFbls4eTUx2y/SO6G6nzKCWU75OmCwFTFbaNHsLlzg='] })
  })

  it('maps client-fingerprint to utls', () => {
    const result = convertTls(makeTLSProxy({ 'client-fingerprint': 'chrome' }))
    expect(result).toEqual({ enabled: true, utls: { enabled: true, fingerprint: 'chrome' } })
  })

  it('wraps the ECH config in PEM, which is what sing-box parses', () => {
    const result = convertTls(makeTLSProxy({ 'ech-opts': { enable: true, config: 'AEX+DQ==' } }))
    expect(result).toEqual({
      enabled: true,
      ech: { enabled: true, config: ['-----BEGIN ECH CONFIGS-----', 'AEX+DQ==', '-----END ECH CONFIGS-----'] },
    })
  })

  it('handles all fields together (full proxy)', () => {
    const result = convertTls(
      makeTLSProxy({
        alpn: ['h2'],
        sni: 'full.example.com',
        'skip-cert-verify': true,
        'client-fingerprint': 'chrome',
        certificate: 'cert',
        'private-key': 'key',
      }),
    )
    expect(result).toEqual({
      enabled: true,
      alpn: ['h2'],
      server_name: 'full.example.com',
      insecure: true,
      client_certificate: ['cert'],
      client_key: ['key'],
      utls: { enabled: true, fingerprint: 'chrome' },
    })
  })
})

/** The same digest in the three shapes mihomo accepts, and what sing-box wants back. */
const HEX = '7EA15B96CE1E4D4C76CBF48EE86EA7CCA09653BE4E982C054C56DA347B0B9738'
const COLONS = '7E:A1:5B:96:CE:1E:4D:4C:76:CB:F4:8E:E8:6E:A7:CC:A0:96:53:BE:4E:98:2C:05:4C:56:DA:34:7B:0B:97:38'
const BASE64 = 'fqFbls4eTUx2y/SO6G6nzKCWU75OmCwFTFbaNHsLlzg='

// Both sides hash the whole DER certificate; only the encoding differs.
describe('certificateSha256', () => {
  it.each([
    ['plain hex', HEX],
    ['colon-separated hex', COLONS],
    ['lower case', HEX.toLowerCase()],
    ['surrounded by whitespace', `  ${HEX}  `],
  ])('re-encodes %s as base64', (_what, fingerprint) => {
    expect(certificateSha256(fingerprint)).toEqual([BASE64])
  })

  it.each([
    ['undefined', undefined],
    ['a browser name left over from the uTLS days', 'chrome'],
    ['a truncated digest', '7EA15B96'],
    ['an over-long digest', `${HEX}AA`],
    ['a non-hex digit', HEX.replace('7E', 'ZZ')],
    ['base64 rather than hex', BASE64],
  ])('rejects %s', (_what, fingerprint) => {
    expect(certificateSha256(fingerprint)).toBeUndefined()
  })
})
