/**
 * The dial options mihomo puts on every proxy. Declared structurally so that `direct`
 * and `wireguard`, which have no `server`/`port`, can use this too.
 */
export interface ClashDialOptions {
  udp?: boolean | undefined
  tfo?: boolean | undefined
  mptcp?: boolean | undefined
  'interface-name'?: string | undefined
  'routing-mark'?: number | undefined
  'dialer-proxy'?: string | undefined
}

export interface SingboxDialOptions {
  detour?: string | undefined
  bind_interface?: string | undefined
  routing_mark?: number | undefined
  tcp_fast_open?: boolean | undefined
  tcp_multi_path?: boolean | undefined
}

/**
 * Map mihomo's per-proxy dial options onto sing-box's shared Dial Fields.
 *
 * These apply to every outbound on both sides, so every converter spreads this in;
 * previously they were only honoured by SSH and Hysteria2, and VLESS parsed then dropped them
 */
export function convertDialFields(proxy: ClashDialOptions): SingboxDialOptions {
  return {
    detour: proxy['dialer-proxy'],
    bind_interface: proxy['interface-name'],
    routing_mark: proxy['routing-mark'],
    tcp_fast_open: proxy.tfo,
    tcp_multi_path: proxy.mptcp,
  }
}

/**
 * sing-box enables both networks by default; Clash's `udp: false` narrows it to TCP.
 *
 * Kept separate from the dial fields because `network` is a per-outbound field that only
 * some outbounds accept. sing-box rejects configs containing unknown keys, so emitting
 * it on `direct`, `http`, `ssh`, `anytls` or `shadowtls` would break the entire config.
 */
export function convertNetwork(proxy: Pick<ClashDialOptions, 'udp'>): 'tcp' | undefined {
  return proxy.udp === false ? 'tcp' : undefined
}
