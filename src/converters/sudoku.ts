import type { z } from 'zod'
import { ClashProxySudoku } from '../schemas/clash/sudoku.ts'
import { SingboxOutboundSudoku } from '../schemas/singbox/sudoku.ts'
import { convertDialFields } from './common/dial.ts'
import { convertTls } from './common/tls.ts'

export const SudokuPipeline = ClashProxySudoku.transform((proxy): z.input<typeof SingboxOutboundSudoku> => {
  const httpMaskOptions = proxy.httpmask
  const maskEnabled = httpMaskOptions !== undefined ? httpMaskOptions.disable !== true : (proxy['http-mask'] ?? true)
  const mode = httpMaskOptions?.mode ?? proxy['http-mask-mode']
  const tlsEnabled = httpMaskOptions !== undefined ? httpMaskOptions.tls === true : proxy['http-mask-tls'] === true
  const host = httpMaskOptions !== undefined ? httpMaskOptions.host : proxy['http-mask-host']
  const rawPathRoot = (httpMaskOptions?.['path-root'] ?? proxy['path-root'])?.trim()
  const pathRoot = rawPathRoot === '' ? undefined : rawPathRoot
  const multiplex = httpMaskOptions?.multiplex ?? proxy['http-mask-multiplex'] ?? proxy.multiplex

  let httpMask: z.input<typeof SingboxOutboundSudoku>['http_mask']
  if (!maskEnabled) {
    // Omitting http_mask leaves the legacy mask enabled in Hiddify sing-box, so disable it explicitly
    httpMask = { enabled: false }
  } else if (
    mode !== undefined ||
    host !== undefined ||
    pathRoot !== undefined ||
    tlsEnabled ||
    proxy['http-mask'] === true ||
    httpMaskOptions !== undefined
  ) {
    httpMask = {
      enabled: true,
      mode,
      host,
      path_root: pathRoot,
      tls: tlsEnabled ? convertTls(proxy) : undefined,
    }
  }

  return {
    type: 'sudoku' as const,
    tag: proxy.name,
    server: proxy.server,
    server_port: proxy.port,
    ...convertDialFields(proxy),
    key: proxy.key,
    aead_method: proxy['aead-method'],
    padding_min: proxy['padding-min'],
    padding_max: proxy['padding-max'],
    table_type: proxy['table-type'],
    enable_pure_downlink: proxy['enable-pure-downlink'],
    custom_table: proxy['custom-table'],
    custom_tables: proxy['custom-tables'],
    multiplex,
    http_mask: httpMask,
  }
}).pipe(SingboxOutboundSudoku)
