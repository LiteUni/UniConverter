import type { ClashSmuxInput } from '../../schemas/clash/common/multiplex.ts'
import type { SingboxMultiplexInput } from '../../schemas/singbox/common/multiplex.ts'

/**
 * Map mihomo's `smux` onto sing-box's `multiplex`. The protocol names are identical on
 * both sides; `statistic` and `only-tcp` have no sing-box equivalent and are dropped.
 */
export function convertMultiplex(smux: ClashSmuxInput | undefined): SingboxMultiplexInput | undefined {
  if (smux?.enabled !== true) {
    return undefined
  }

  const brutal = smux['brutal-opts']
  return {
    enabled: true,
    protocol: smux.protocol,
    max_connections: smux['max-connections'],
    min_streams: smux['min-streams'],
    max_streams: smux['max-streams'],
    padding: smux.padding,
    // Both sides count bandwidth in Mbps, so the numbers carry over unchanged.
    brutal: brutal?.enabled === true ? { enabled: true, up_mbps: brutal.up, down_mbps: brutal.down } : undefined,
  }
}
