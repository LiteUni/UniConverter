import { ClashConfigProbe } from '../schemas/clash/config.ts'
import { SingboxConfigProbe } from '../schemas/singbox/config.ts'

export interface ClassifiedInputs {
  clash: object[]
  singbox: object[]
}

/**
 * Sort each document into a Clash or a sing-box config. Anything matching neither is an
 * error rather than being silently treated as Clash, which produced an empty config.
 */
export function classifyInputs(documents: { source: string; value: object }[]): ClassifiedInputs {
  const clash: object[] = []
  const singbox: object[] = []

  for (const { source, value } of documents) {
    if (ClashConfigProbe.safeParse(value).success) {
      clash.push(value)
    } else if (SingboxConfigProbe.safeParse(value).success) {
      singbox.push(value)
    } else {
      throw new Error(`${source} is neither a Clash config (needs "proxies") nor a sing-box config`)
    }
  }

  return { clash, singbox }
}
