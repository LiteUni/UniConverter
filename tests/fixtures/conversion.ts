import type { Options } from '../../src/convert/options.ts'
import type { SingboxConfig } from '../../src/schemas/singbox/config.ts'
import { convert } from '../../src/convert/convert.ts'

export interface ProxyOutboundWithResolver {
  tag: string
  type: string
  domain_resolver?: { server: string; strategy?: string }
  [key: string]: unknown
}

export function parseConvert(
  clashInput: Record<string, unknown>,
  singboxInput: Record<string, unknown> = {},
  options: Options = {},
): SingboxConfig {
  return convert(clashInput, singboxInput, options).config
}
