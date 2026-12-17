export type SingboxVariant = 'upstream' | 'hiddify'

export interface Options {
  variant?: SingboxVariant
  outbound?: {
    domainresolver?: { tag?: string }
    /** Extra proxy groups, each collecting the outbounds whose tag `match` accepts */
    group?: { tag: string; match: RegExp }[]
    /**
     * Tags to keep out of every URLTest group, such as WARP or a relay, so they cannot silently win a latency race and capture the default route
     */
    noUrltest?: string[]
    selector?: {
      default?: number
      tag?: string[]
    }
  }
}
