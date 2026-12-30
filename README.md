# UniConverter

Convert pure proxy outbound configurations between supported proxy dialects through a single typed intermediate representation.

## Formats

UniConverter parses and emits six dialects defined by `Format` in [`crates/uniconverter-core/src/detect.rs`](./crates/uniconverter-core/src/detect.rs): `clash`, `sing-box`, `hiddify`, `xray`, `v2fly`, and `uri`. Structured inputs accept both YAML and JSON, and URI inputs accept plain line-delimited links or Base64 subscriptions. Supported protocols and fields are defined by `IrProtocol` in [`crates/uniconverter-core/src/ir/protocol.rs`](./crates/uniconverter-core/src/ir/protocol.rs).

A few dialect mappings are worth knowing:

- **ShadowTLS chains**: `sing-box`, `hiddify`, `xray`, and `v2fly` represent ShadowTLS as a standalone node referenced through `detour`, while `clash` and `uri` fold a uniquely referenced, endpoint-matching pair inline via `mark_auxiliary_shadowtls` and `fold_inline_shadowtls` in [`crates/uniconverter-core/src/passes/chains.rs`](./crates/uniconverter-core/src/passes/chains.rs).
- **Endpoints**: WireGuard/AmneziaWG, Tailscale, and OpenVPN nodes are emitted under `endpoints` in `sing-box` and `hiddify`.
- **Entry geolocation**: `--entry-geo-db` points at a MaxMind Country `.mmdb` file and appends `|IN-<CC>` to each non-auxiliary node's tag through `annotate_entry_geo` in [`crates/uniconverter-geo/src/annotate.rs`](./crates/uniconverter-geo/src/annotate.rs). Unique entry hostnames are resolved in parallel through the system DNS resolver (`SystemResolver` in [`crates/uniconverter-geo/src/resolver.rs`](./crates/uniconverter-geo/src/resolver.rs)); for an unambiguous paired ShadowTLS chain, the auxiliary shell's host is resolved and `<old_tag>-shadowtls` is renamed alongside its owning node. MaxMind lookup prefers `country` and falls back to `registered_country` (`pick_country` in [`crates/uniconverter-geo/src/country_db.rs`](./crates/uniconverter-geo/src/country_db.rs)). Unresolved hosts and missing countries keep their original tag with a warning on stderr.

## Usage

Run `uniconverter convert --help` for the full flag reference (defined by `ConvertArgs` in [`crates/uniconverter/src/command.rs`](./crates/uniconverter/src/command.rs)). Each input can be a local path, an `http(s)` URL, or `-` for stdin (at most once). When `-f/--from` is `auto`, each input source is detected independently, and parsed nodes are concatenated in input order.

```shell
uniconverter convert --to sing-box ./nodes.yaml -o ./out.json
uniconverter convert --to clash ./sub.json -o ./clash.yaml
uniconverter convert --to clash --json ./sub.json
uniconverter convert --to clash ./sub.json -o ./clash.json
uniconverter convert --to uri --base64 ./nodes.yaml
uniconverter convert -f clash --to hiddify --domain-resolver-tag dns-local ./a.yaml ./b.yaml -o ./hiddify.json
uniconverter convert --to xray --entry-geo-db ./Country.mmdb - < ./nodes.yaml > ./xray.json
```

Non-fatal warnings are printed to stderr unless `-q`/`--quiet` is set. Output to a regular file is written atomically while preserving existing permissions and symlinks; special files such as `/dev/null` and FIFOs are written directly.

## Development

Requirements:

- [Rust](https://www.rust-lang.org/) nightly toolchain with `clippy` and `rustfmt`
- [cargo-nextest](https://nexte.st/) (optional, for running tests)
- [devenv](https://devenv.sh/) (optional, configured in [`devenv.nix`](./devenv.nix))
- [Nix](https://nixos.org/) with flakes enabled (optional, configured in [`flake.nix`](./flake.nix), [`package.nix`](./package.nix), and [`Cargo.nix`](./Cargo.nix))

Common commands:

```shell
devenv shell
cargo run -- convert --to sing-box ./crates/uniconverter-core/tests/fixtures/clash.yaml
cargo nextest run --workspace
cargo clippy --workspace --all-targets
cargo fmt --all --check
cargo build --release
crate2nix generate
nix build
```

## License

Licensed under `GPL-3.0-only`. See [`LICENSE`](./LICENSE).
