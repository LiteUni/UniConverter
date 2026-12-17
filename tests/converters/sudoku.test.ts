import { SudokuPipeline } from '../../src/converters/sudoku.ts'

describe('sudoku pipeline', () => {
  const base = {
    type: 'sudoku' as const,
    name: 'sudoku-01',
    server: 'example.com',
    port: 8443,
    key: 'secret-key',
  }

  it('omits http_mask when legacy mask defaults apply and never emits network', () => {
    const result = SudokuPipeline.parse({ ...base, udp: false })

    expect(result).toMatchObject({
      type: 'sudoku',
      tag: 'sudoku-01',
      server: 'example.com',
      server_port: 8443,
      key: 'secret-key',
    })
    expect(result.http_mask).toBeUndefined()
    expect(result).not.toHaveProperty('network')
  })

  it.each([{ 'http-mask': false }, { 'http-mask': true, httpmask: { disable: true } }])(
    'explicitly disables http_mask for %j',
    override => {
      const result = SudokuPipeline.parse({ ...base, ...override })

      expect(result.http_mask).toEqual({ enabled: false })
    },
  )

  it('maps nested httpmask over flat options and builds TLS when http-mask-tls is enabled', () => {
    const result = SudokuPipeline.parse({
      ...base,
      sni: 'cdn.example.com',
      'http-mask-mode': 'stream',
      'http-mask-tls': false,
      'http-mask-host': 'flat.example.com',
      'path-root': 'flat',
      multiplex: 'off',
      'http-mask-multiplex': 'auto',
      httpmask: {
        disable: false,
        mode: 'ws',
        tls: true,
        host: 'nested.example.com',
        'path-root': 'nested',
        multiplex: 'on',
      },
    })

    expect(result.multiplex).toBe('on')
    expect(result.http_mask).toEqual({
      enabled: true,
      mode: 'ws',
      host: 'nested.example.com',
      path_root: 'nested',
      tls: {
        enabled: true,
        server_name: 'cdn.example.com',
      },
    })
  })

  it('lets http-mask-multiplex override multiplex and maps flat http-mask-tls', () => {
    const result = SudokuPipeline.parse({
      ...base,
      'aead-method': 'aes-128-gcm',
      'padding-min': 5,
      'padding-max': 20,
      'table-type': 'prefer_ascii',
      'enable-pure-downlink': false,
      'custom-table': 'xpxvvpvv',
      multiplex: 'off',
      'http-mask-multiplex': 'auto',
      'http-mask-mode': 'poll',
      'http-mask-tls': true,
    })

    expect(result).toMatchObject({
      aead_method: 'aes-128-gcm',
      padding_min: 5,
      padding_max: 20,
      table_type: 'prefer_ascii',
      enable_pure_downlink: false,
      custom_table: 'xpxvvpvv',
      multiplex: 'auto',
      http_mask: {
        enabled: true,
        mode: 'poll',
        tls: { enabled: true },
      },
    })
  })
})
