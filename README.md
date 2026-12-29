# Clash2sing-box

Convert [Clash](https://github.com/MetaCubeX/mihomo) configurations to [sing-box](https://sing-box.sagernet.org/) configurations.

## About

### Features

#### Protocols

| Clash type    | Status | Note                                                                                                   |
| ------------- | ------ | ------------------------------------------------------------------------------------------------------ |
| `anytls`      | O      |                                                                                                        |
| `direct`      | O      |                                                                                                        |
| `http`        | O      | sing-box limitation: layer tls not supported                                                           |
| `hysteria`    | O      | sing-box limitation: protocol `faketcp`/`wechat-video` not supported                                   |
| `hysteria2`   | O      |                                                                                                        |
| `masque`      | O      | Requires `--variant hiddify`                                                                           |
| `mieru`       | O      | Requires `--variant hiddify`                                                                           |
| `openvpn`     | ?      | TLS mode only, as an `endpoints` entry; TAP devices unsupported                                        |
| `reject`      | O      | Becomes a `block` outbound                                                                             |
| `shadowquic`  | O      | Requires `--variant hiddify`                                                                           |
| `snell`       | ?      | Only version 4: sing-box implements 4 and 6, mihomo speaks 1-5                                         |
| `socks5`      | O      | sing-box limitation: layer tls not supported                                                           |
| `ss`          | O      | Including `plugin: shadow-tls` — see below                                                             |
| `ssh`         | O      |                                                                                                        |
| `sudoku`      | O      | Requires `--variant hiddify`                                                                           |
| `tailscale`   | O      | Emitted as an `endpoints` entry — see below                                                            |
| `trojan`      | ?      | Trojan-Go features not implemented                                                                     |
| `trusttunnel` | O      | Requires `--variant hiddify`                                                                           |
| `tuic`        | O      |                                                                                                        |
| `vmess`       | O      | sing-box limitation: protocol tcp not supported                                                        |
| `vless`       | O      | sing-box limitation: protocol tcp not supported                                                        |
| `wireguard`   | O      | Emitted as an `endpoints` entry — see below; `amnezia-wg-option` emits `awg` under `--variant hiddify` |

That is every mihomo proxy type sing-box (or Hiddify's sing-box fork with `--variant hiddify`) can express. The rest have no counterpart: `gost-relay`, `zerotier`, `easytier`, `rematch`, plus two sing-box removed outright — `ssr` (removed in 1.6.0) and `dns` (removed in 1.13.0 in favour of route rule actions).

`direct` and `reject` stay selectable but are kept out of the generated URLTest group:
URLTest picks the lowest-latency member, and `direct` would always win the race while
`block` would always lose it.

A proxy that cannot be converted — an unknown protocol, an unsupported option, or a
malformed entry — is skipped with a warning on stderr. The rest of the subscription is
still converted.

##### Two protocols that do not map one-to-one

**ShadowTLS** is a protocol-agnostic TLS masquerade that carries no encryption of its
own, so sing-box models it as a standalone outbound that the inner proxy reaches through
`detour`, while Clash folds it into the inner proxy as a SIP003-style plugin. One
`ss` proxy with `plugin: shadow-tls` therefore becomes **two** outbounds. Only the inner
one is offered in proxy groups: selecting a bare ShadowTLS shell would give you a tunnel
with nothing inside it.

**WireGuard**, **Tailscale** and **OpenVPN** become top-level `endpoints` entries rather
than outbounds — that is where sing-box puts them (WireGuard's outbound was deprecated in
1.11.0 and removed in 1.13.0; Tailscale arrived in 1.12.0 and OpenVPN in 1.14.0). They are
still ordinary proxy targets, so groups reference them. The `endpoints` section is only
emitted when one of these is actually present.

OpenVPN carries a few judgement calls worth knowing about: mihomo's legacy `cipher` maps
to `data_ciphers_fallback` (an explicit `data-ciphers-fallback` wins), the default
`key-direction: bidirectional` is dropped because sing-box accepts only `server`/`client`,
and `dev: tap` is reported as unsupported since sing-box provides TUN only.

#### Options

| Name                | Status | Note                                                                                                                                  |
| ------------------- | ------ | ------------------------------------------------------------------------------------------------------------------------------------- |
| Dial fields         | O      | `udp`/`tfo`/`mptcp`/`interface-name`/`routing-mark`/`dialer-proxy`, on every protocol                                                 |
| Multiplex           | O      | `smux` → `multiplex` (incl. `brutal-opts`), on `ss`/`trojan`/`vmess`/`vless`                                                          |
| V2Ray transport     | O      | `ws`/`h2`/`http`/`grpc`/`httpupgrade`, on `vmess`/`vless`/`trojan`; `xhttp` (`vless`) and `kcp` (`vmess`) require `--variant hiddify` |
| VLESS encryption    | O      | `encryption` → `encryption`, requires `--variant hiddify`                                                                             |
| REALITY             | O      | From `reality-opts`, on every TLS-capable protocol                                                                                    |
| ECH                 | O      | `ech-opts.config` → `ech.config`, rewrapped as PEM                                                                                    |
| uTLS fingerprint    | O      | From `client-fingerprint`                                                                                                             |
| Client certificate  | O      | `certificate` + `private-key` → `client_certificate` + `client_key`                                                                   |
| UDP packet encoding | O      | `packet-encoding` → `packet_encoding` (`packetaddr`/`xudp`)                                                                           |
| IP Version          | ?      | `ip-version` → `domain_resolver.strategy`, needs `--outbound-domainresolver-tag`                                                      |
| Certificate pinning | O      | `fingerprint` → `certificate_sha256`, re-encoded from hex to base64                                                                   |

Targets the sing-box `testing` branch (1.15.0-alpha). `domain_strategy` is deliberately
not emitted: it was deprecated in 1.12.0 and removed in 1.14.0 in favour of
`domain_resolver`.

mihomo's `fingerprint` is not a browser profile — that is `client-fingerprint` — but the
SHA-256 of the whole server certificate. sing-box hashes the same thing in
`certificate_sha256`, new in 1.15.0-alpha.8, so the two differ only in encoding and the
value carries over. A `fingerprint` that is not a hex digest is dropped with a warning.

## Usage

### Command line

```shell
$ clash2sing-box convert --help
Convert Clash and sing-box configurations into one sing-box config

Usage: clash2sing-box convert [OPTIONS] <input>...

Arguments:
  <input>...
          Input files or http(s) URLs

Options:
  -o, --output <STRING>
          Output file path (default: stdout)

  -q, --quiet
          Suppress non-error output

      --outbound-domainresolver-tag <STRING>
          The name of the domain resolver, required for setting resolver strategy

  -v, --verbose
          Enable verbose debug logging

      --outbound-entry-geo-db <STRING>
          Path to a MaxMind Country mmdb; appends |IN-<CC> for each proxy's entry address

      --outbound-group <tag=regex>
          An extra proxy group as "tag=regex", matched against outbound tags; repeatable

      --outbound-no-urltest <STRING...>
          Tag(s) to keep out of every URLTest group, selectable by hand only; repeatable or comma-separated

      --outbound-selector-default <INTEGER>
          Use the n-th outbound as the default in the selector outbound

      --outbound-selector-tag <STRING...>
          The name(s) of the selector outbound(s); repeatable, or comma-separated

      --variant <VARIANT>
          Target sing-box variant

          Possible values:
          - upstream: Official upstream sing-box
          - hiddify:  Hiddify sing-box fork supporting extra protocols and transports

          [default: upstream]

  -h, --help
          Print help (see a summary with '-h')
```

Inputs may be local paths or `http(s)` URLs, and may be Clash YAML/JSON or sing-box JSON.
Each input is classified automatically: a document with `proxies` is treated as Clash, and
one with `log`/`dns`/`inbounds`/`outbounds`/`endpoints`/`route` as sing-box. Multiple inputs of the
same kind are deep-merged, so a sing-box config supplies the `dns`, `log` and `route`
sections that the generated outbounds are merged into.

`--outbound-selector-tag` takes one tag per occurrence, and each occurrence may also be a
comma-separated list — the two forms may be mixed.

```shell
$ clash2sing-box convert ./crates/clash2sing-box-core/tests/fixtures/clash.yaml -o ./sing-box.json
$ clash2sing-box convert https://example.com/subscription.yaml ./base.json -o ./sing-box.json
$ clash2sing-box convert ./crates/clash2sing-box-core/tests/fixtures/clash.yaml --outbound-selector-tag proxy,streaming
$ clash2sing-box convert ./crates/clash2sing-box-core/tests/fixtures/clash.yaml --outbound-selector-tag proxy --outbound-selector-tag streaming
$ clash2sing-box convert ./crates/clash2sing-box-core/tests/fixtures/clash.yaml --variant hiddify -o ./sing-box.json
```

### Proxy groups

Every conversion emits a `proxy` selector over everything and a `urltest-proxy` racing the
latency-testable subset. `--outbound-group` adds two outbounds per group: a
`urltest-<tag>` racing the latency-testable nodes whose **tag** the regex accepts, and a
selector `<tag>` whose members are `urltest-<tag>` followed by every matching node
(default `urltest-<tag>`). Route rules point at `<tag>`; picking a node overrides the
race by hand:

```shell
$ clash2sing-box convert ./nodes.yaml \
    --outbound-group 'hk=(?<!-)\bHK\b' \
    --outbound-group 'netflix=\bNF\b'
```

The flag is repeatable and is **not** comma-split, because a pattern may contain a comma.
It splits on the first `=`, so a pattern may contain one of those too. Patterns are
compiled without flags, which makes them case-sensitive.

Two behaviours are worth knowing before you point route rules at a group:

- When no matching node can race — either the regex matches nothing or it only hits
  `--outbound-no-urltest`, `direct` or `block` tags — no `urltest-<tag>` is emitted, and
  the `<tag>` selector falls back to `urltest-proxy` ahead of any matching non-raceable
  nodes. That keeps route rules resolving and avoids an empty member list, while keeping
  any non-raceable matches pickable by hand.
- Groups stay out of both `proxy` and `urltest-proxy`: `proxy` holds `urltest-proxy` plus
  the individual nodes only, and nesting a race inside `urltest-proxy` would skew the
  latency comparison the same way `direct` would.

A `<tag>` or `urltest-<tag>` that collides with a node, a selector or `urltest-proxy` is an
error rather than a config sing-box will reject later.

`--outbound-no-urltest` keeps a tag selectable (including inside group selectors) but out
of every URLTest group, including each group's `urltest-<tag>` — "not latency-testable" is
a property of the outbound, not of one group:

```shell
$ clash2sing-box convert ./nodes.yaml ./warp-endpoint.json --outbound-no-urltest warp
```

This is for an outbound you pick deliberately rather than by latency. A WARP endpoint is
the usual case: it is fast enough to keep winning a race it has no business being in, and
whatever wins `urltest-proxy` is where unmatched traffic goes. Unlike `direct` and `block`
— excluded by type, because they structurally break a race — this is a judgement about a
specific node, so it is named by tag. A tag matching no outbound is reported as a warning
rather than ignored, since the alternative is a silent typo.

### Entry geolocation

Subscription checkers rename nodes after the address traffic **exits** from — the half you
cannot read off the config. The **entry** is the `server` field, sitting right there
ungeolocated, and the two differ whenever a node relays. `--outbound-entry-geo-db` fills
that half in, appending `|IN-<CC>` to each Clash proxy's name:

```
🇭🇰HK¹⁺_3|12.3MB/s|GPT⁺|YT|NF|0%|IN-JP
└──exit──┘                        └entry┘
```

Point it at any MaxMind Country `.mmdb`. Hostnames are resolved once each, in parallel,
with a short DNS timeout; a node whose entry cannot be located keeps its original name and
converts as usual, with a warning on stderr.

The hyphen in `IN-JP` is deliberate: it is what keeps an entry tag out of a region group
written as `(?<!-)\bJP\b`, the same guard that already skips exit-side qualifiers like
`TK-US` or `-US⁰`.

Only Clash input is annotated. sing-box fragments are hand-written, so their tags already
say what you meant, and rewriting them would mean chasing every `detour` and group
membership pointing at the old tag.

A record's `country` wins where present, falling back to `registered_country`. Anycast
ranges — Cloudflare's, and plenty of entry hosts sit behind those — carry no `country` at
all and would otherwise go unlabelled; but the two disagree often enough that the order
matters, an Alibaba Hong Kong address reading `country: HK, registered_country: US`.

Caveats: lookups go through the system resolver, so with a TUN interface up a hostname
resolves the way your proxy sees it; only the first address of a multi-record host is used;
and a Country database gives you a country, not a city or an ASN.

This is a command line tool, not a library: internal crates under `crates/` are free to change between versions.

## Development

### Requirements

- [Rust](https://www.rust-lang.org/) nightly toolchain (with `clippy` and `rustfmt`)
- [cargo-nextest](https://nexte.st/) (optional, for running tests)
- [devenv](https://devenv.sh/) (optional, provisions the toolchain and tools from [`devenv.nix`](./devenv.nix))
- [Nix](https://nixos.org/) with flakes enabled (optional, for building via [`flake.nix`](./flake.nix), [`package.nix`](./package.nix), and [`Cargo.nix`](./Cargo.nix))

### Tasks

```shell
$ devenv shell                                                                         # enter the reproducible dev shell
$ cargo run -- convert ./crates/clash2sing-box-core/tests/fixtures/clash.yaml          # run the CLI from source
$ cargo nextest run --workspace                                                        # run the test suite
$ cargo clippy --workspace --all-targets                                               # lint
$ cargo fmt --all                                                                      # format
$ cargo build --release                                                                # build the release binary
$ crate2nix generate                                                                   # regenerate Cargo.nix after dependency changes
$ nix build                                                                            # build the packaged binary with Nix
```
