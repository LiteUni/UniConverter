//! Integration tests for conversion orchestration, groups, normalizations, domain resolver, and merge.

#[cfg(test)]
mod tests {
    use std::{fs, slice};

    use clash2sing_box_core::options::{
        DomainResolverOptions, GroupSpec, Options, OutboundOptions, SelectorOptions, SingboxVariant,
    };
    use clash2sing_box_core::yaml::parse_yaml;
    use clash2sing_box_core::{ConvertError, convert, merge_objects};
    use serde_json::{Map, Value, json};

    const HEX: &str = "7EA15B96CE1E4D4C76CBF48EE86EA7CCA09653BE4E982C054C56DA347B0B9738";
    const COLONS: &str = "7E:A1:5B:96:CE:1E:4D:4C:76:CB:F4:8E:E8:6E:A7:CC:A0:96:53:BE:4E:98:2C:05:4C:56:DA:34:7B:0B:97:38";
    const BASE64: &str = "fqFbls4eTUx2y/SO6G6nzKCWU75OmCwFTFbaNHsLlzg=";

    fn as_object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            other => panic!("expected object, got {other}"),
        }
    }

    fn checked_vmess(name: &str) -> Value {
        json!({
            "name": name,
            "type": "vmess",
            "server": "198.51.100.1",
            "port": 443,
            "uuid": "12345678-1234-1234-1234-123456789abc",
            "alterId": 0,
            "cipher": "auto",
        })
    }

    fn vless(name: &str) -> Value {
        json!({
            "name": name,
            "type": "vless",
            "server": "198.51.100.11",
            "port": 443,
            "uuid": "12345678-1234-1234-1234-123456789abc",
        })
    }

    fn find_group<'a>(config: &'a Map<String, Value>, tag: &str) -> Option<&'a Value> {
        config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| {
                entry.get("tag").and_then(Value::as_str) == Some(tag)
                    && matches!(
                        entry.get("type").and_then(Value::as_str),
                        Some("selector" | "urltest")
                    )
            })
    }

    fn tags_of(config: &Map<String, Value>) -> Vec<&str> {
        config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["tag"].as_str().unwrap())
            .collect()
    }

    fn run_with_groups(
        proxies: &[Value],
        specs: &[(&str, &str)],
    ) -> Result<Map<String, Value>, ConvertError> {
        let options = Options {
            variant: SingboxVariant::Upstream,
            outbound: Some(OutboundOptions {
                group: specs
                    .iter()
                    .map(|(tag, pat)| GroupSpec::parse(&format!("{tag}={pat}")).unwrap())
                    .collect(),
                ..OutboundOptions::default()
            }),
        };
        convert(
            &as_object(json!({ "proxies": proxies })),
            &Map::new(),
            &options,
        )
        .map(|r| r.config)
    }

    #[test]
    fn merge_objects_matches_deepmerge_semantics() {
        assert_eq!(merge_objects([]), Map::new());
        assert_eq!(
            merge_objects([as_object(json!({})), as_object(json!({}))]),
            Map::new()
        );
        assert_eq!(
            Value::Object(merge_objects([
                as_object(json!({ "a": { "x": 1 } })),
                as_object(json!({ "a": { "y": 2 } })),
            ])),
            json!({ "a": { "x": 1, "y": 2 } })
        );
        assert_eq!(
            Value::Object(merge_objects([
                as_object(json!({ "a": [1] })),
                as_object(json!({ "a": [2] })),
            ])),
            json!({ "a": [1, 2] })
        );
        assert_eq!(
            Value::Object(merge_objects([
                as_object(json!({ "a": 1 })),
                as_object(json!({ "a": 2 })),
            ])),
            json!({ "a": 2 })
        );
    }

    #[test]
    fn converts_mixed_ext_proxies_groups_defaults_and_merges_singbox_sections() {
        let clash = as_object(json!({
            "proxies": [checked_vmess("vmess-01"), vless("vless-01")],
        }));
        let singbox = as_object(json!({
            "dns": { "servers": [{ "tag": "google", "address": "tls://8.8.8.8" }] },
            "log": { "level": "info" },
            "outbounds": [{ "type": "direct", "tag": "direct-out" }],
        }));

        let result = convert(&clash, &singbox, &Options::default()).unwrap();
        assert_eq!(result.warnings, Vec::<String>::new());
        assert_eq!(result.config["dns"]["servers"][0]["tag"], "google");
        assert_eq!(result.config["log"]["level"], "info");
        assert_eq!(
            tags_of(&result.config),
            vec![
                "proxy",
                "urltest-proxy",
                "vmess-01",
                "vless-01",
                "direct-out"
            ]
        );
        assert_eq!(
            find_group(&result.config, "proxy").unwrap(),
            &json!({
                "type": "selector",
                "tag": "proxy",
                "outbounds": ["urltest-proxy", "vmess-01", "vless-01", "direct-out"],
                "default": "urltest-proxy",
            })
        );
        assert_eq!(
            find_group(&result.config, "urltest-proxy").unwrap(),
            &json!({
                "type": "urltest",
                "tag": "urltest-proxy",
                "outbounds": ["vmess-01", "vless-01"],
            })
        );
    }

    #[test]
    fn handles_custom_selector_tags_and_default_ordinals() {
        let clash = as_object(json!({
            "proxies": [checked_vmess("vmess-01"), vless("vless-01")],
        }));
        let custom_selectors = convert(
            &clash,
            &Map::new(),
            &Options {
                variant: SingboxVariant::Upstream,
                outbound: Some(OutboundOptions {
                    selector: Some(SelectorOptions {
                        default: Some(-1),
                        tag: Some(vec![
                            "my-selector".to_owned(),
                            "another-selector".to_owned(),
                        ]),
                    }),
                    ..OutboundOptions::default()
                }),
            },
        )
        .unwrap();
        assert_eq!(
            find_group(&custom_selectors.config, "my-selector").unwrap()["default"],
            "vless-01"
        );
        assert_eq!(
            find_group(&custom_selectors.config, "another-selector").unwrap()["default"],
            "vless-01"
        );

        let ordinal_zero = convert(
            &clash,
            &Map::new(),
            &Options {
                variant: SingboxVariant::Upstream,
                outbound: Some(OutboundOptions {
                    selector: Some(SelectorOptions {
                        default: Some(0),
                        tag: None,
                    }),
                    ..OutboundOptions::default()
                }),
            },
        )
        .unwrap();
        assert_eq!(
            find_group(&ordinal_zero.config, "proxy").unwrap()["default"],
            "vmess-01"
        );

        for bad in [99, -3] {
            let err = convert(
                &clash,
                &Map::new(),
                &Options {
                    variant: SingboxVariant::Upstream,
                    outbound: Some(OutboundOptions {
                        selector: Some(SelectorOptions {
                            default: Some(bad),
                            tag: None,
                        }),
                        ..OutboundOptions::default()
                    }),
                },
            )
            .unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("Invalid outbound ordinal number {bad}: there are 2 outbound(s)")
            );
        }
    }

    #[test]
    fn handles_resilience_and_adopted_singbox_entries() {
        let broken_named = json!({ "name": "broken", "type": "vmess", "server": "x" });
        let unidentified = json!({ "server": "x", "port": 1 });
        let unknown =
            json!({ "name": "weird", "type": "not-a-protocol", "server": "1.2.3.4", "port": 1 });
        let good = vless("good-vless");

        let result = convert(
        &as_object(json!({ "proxies": [unidentified, broken_named, unknown, good] })),
        &as_object(json!({
            "outbounds": [{ "type": "direct" }],
            "endpoints": [{ "type": "wireguard" }, { "type": "wireguard", "tag": "wg-provided" }],
        })),
        &Options::default(),
    )
    .unwrap();

        assert_eq!(
            tags_of(&result.config),
            vec!["proxy", "urltest-proxy", "good-vless"]
        );
        assert_eq!(
            result.config["endpoints"],
            json!([{ "type": "wireguard", "tag": "wg-provided" }])
        );
        assert!(
            find_group(&result.config, "proxy").unwrap()["outbounds"]
                .as_array()
                .unwrap()
                .contains(&json!("wg-provided"))
        );
        assert!(result.warnings[0].contains("Skipping proxy at index 0:"));
        assert!(result.warnings[1].contains("Skipping proxy \"broken\" (type: vmess):"));
        assert!(result.warnings[2].contains("Skipping proxy \"weird\" (type: not-a-protocol):"));
        assert_eq!(
            result.warnings[3],
            "Skipping sing-box outbound at index 0: missing a string \"tag\""
        );
        assert_eq!(
            result.warnings[4],
            "Skipping sing-box endpoint at index 0: missing a string \"tag\""
        );

        let empty = convert(&Map::new(), &Map::new(), &Options::default()).unwrap();
        assert_eq!(tags_of(&empty.config), vec!["proxy", "urltest-proxy"]);
        assert_eq!(empty.warnings, Vec::<String>::new());
    }

    #[test]
    fn normalizations_and_fingerprint_pinning_end_to_end() {
        let flow_res = convert(
            &as_object(json!({
                "proxies": [{
                    "name": "vless-flow",
                    "type": "vless",
                    "server": "1.2.3.4",
                    "port": 443,
                    "uuid": "aaaaaaaa-bbbb-cccc-dddd-111111111111",
                    "flow": "xtls-rprx-direct",
                }],
            })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(
            flow_res.warnings,
            vec![
                "Normalized VLESS flow \"xtls-rprx-direct\" to \"xtls-rprx-vision\" for proxy \"vless-flow\""
            ]
        );

        let pinned_colons = convert(
            &as_object(json!({
                "proxies": [{
                    "name": "home-01",
                    "type": "vless",
                    "server": "1.2.3.4",
                    "port": 443,
                    "uuid": "aaaaaaaa-bbbb-cccc-dddd-111111111111",
                    "tls": true,
                    "sni": "e.com",
                    "fingerprint": COLONS,
                }],
            })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(pinned_colons.warnings, Vec::<String>::new());
        let tls_colons = &pinned_colons.config["outbounds"].as_array().unwrap()[2]["tls"];
        assert_eq!(
            tls_colons,
            &json!({ "enabled": true, "server_name": "e.com", "certificate_sha256": [BASE64] })
        );

        let pinned_hex = convert(
            &as_object(json!({
                "proxies": [{
                    "name": "home-02",
                    "type": "vless",
                    "server": "1.2.3.4",
                    "port": 443,
                    "uuid": "aaaaaaaa-bbbb-cccc-dddd-111111111111",
                    "tls": true,
                    "fingerprint": HEX,
                }],
            })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert!(
            pinned_hex.config["outbounds"].as_array().unwrap()[2]["tls"]
                .get("certificate")
                .is_none()
        );

        let bad_fp = convert(
            &as_object(json!({
                "proxies": [{
                    "name": "home-03",
                    "type": "vless",
                    "server": "1.2.3.4",
                    "port": 443,
                    "uuid": "aaaaaaaa-bbbb-cccc-dddd-111111111111",
                    "tls": true,
                    "sni": "e.com",
                    "fingerprint": "chrome",
                }],
            })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(
            bad_fp.config["outbounds"].as_array().unwrap()[2]["tls"],
            json!({ "enabled": true, "server_name": "e.com" })
        );
        assert_eq!(
            bad_fp.warnings,
            vec![
                "Dropped \"fingerprint\" from proxy \"home-03\": expected a hex SHA-256 certificate digest, which is what mihomo pins on; a browser name belongs in \"client-fingerprint\""
            ]
        );
    }

    #[test]
    fn domain_resolver_maps_ip_version_strategies() {
        let options = Options {
            variant: SingboxVariant::Upstream,
            outbound: Some(OutboundOptions {
                domainresolver: Some(DomainResolverOptions {
                    tag: Some("dns-proxy".to_owned()),
                }),
                ..OutboundOptions::default()
            }),
        };

        for (ip_version, expected_strategy) in [
            ("ipv6-prefer", Some("prefer_ipv6")),
            ("ipv4", Some("ipv4_only")),
            ("ipv6", Some("ipv6_only")),
            ("ipv4-prefer", Some("prefer_ipv4")),
            ("dual", None),
        ] {
            let mut proxy = as_object(checked_vmess("v"));
            proxy.insert("ip-version".to_owned(), json!(ip_version));
            let res = convert(
                &as_object(json!({ "proxies": [Value::Object(proxy)] })),
                &Map::new(),
                &options,
            )
            .unwrap();
            let outbound = &res.config["outbounds"].as_array().unwrap()[2];
            assert_eq!(outbound["domain_resolver"]["server"], "dns-proxy");
            assert_eq!(
                outbound["domain_resolver"]
                    .get("strategy")
                    .and_then(Value::as_str),
                expected_strategy
            );
        }
    }

    #[test]
    fn proxy_groups_regex_fallback_and_collisions() {
        let hk = checked_vmess("🇭🇰HK¹⁺_1|12.3MB/s|GPT⁺|YT|NF|0%");
        let jp = checked_vmess("🇯🇵JP²_1|8.1MB/s|YT-JP");
        let us = checked_vmess("🇺🇸US¹-HK⁰_1|3.4MB/s|GPT⁺");
        let relay = checked_vmess("🇸🇬SG¹-JP⁰_1|5.0MB/s|IN-JP");

        let config =
            run_with_groups(&[hk.clone(), jp.clone(), us], &[("hk", r"(?<!-)\bHK\b")]).unwrap();
        assert_eq!(
            find_group(&config, "hk").unwrap(),
            &json!({
                "type": "selector",
                "tag": "hk",
                "outbounds": ["urltest-hk", hk["name"]],
                "default": "urltest-hk",
            })
        );
        assert_eq!(
            find_group(&config, "urltest-hk").unwrap(),
            &json!({
                "type": "urltest",
                "tag": "urltest-hk",
                "outbounds": [hk["name"]],
            })
        );
        assert_eq!(
            find_group(&config, "urltest-proxy").unwrap()["outbounds"],
            json!([hk["name"], jp["name"], "🇺🇸US¹-HK⁰_1|3.4MB/s|GPT⁺"])
        );

        let guarded = run_with_groups(&[jp.clone(), relay], &[("jp", r"(?<!-)\bJP\b")]).unwrap();
        assert_eq!(
            find_group(&guarded, "urltest-jp").unwrap()["outbounds"],
            json!([jp["name"]])
        );

        let unmatched =
            run_with_groups(slice::from_ref(&hk), &[("netflix", "__nomatch__")]).unwrap();
        assert_eq!(
            find_group(&unmatched, "netflix").unwrap(),
            &json!({
                "type": "selector",
                "tag": "netflix",
                "outbounds": ["urltest-proxy"],
                "default": "urltest-proxy",
            })
        );
        assert!(find_group(&unmatched, "urltest-netflix").is_none());

        let adopted_match = convert(
            &as_object(json!({ "proxies": [hk] })),
            &as_object(json!({ "outbounds": [{ "type": "anytls", "tag": "anytls-wap-v4" }] })),
            &Options {
                variant: SingboxVariant::Upstream,
                outbound: Some(OutboundOptions {
                    group: vec![GroupSpec::parse("self=^anytls-wap").unwrap()],
                    ..OutboundOptions::default()
                }),
            },
        )
        .unwrap();
        assert_eq!(
            find_group(&adopted_match.config, "urltest-self").unwrap()["outbounds"],
            json!(["anytls-wap-v4"])
        );
    }

    #[test]
    fn proxy_groups_reject_collisions() {
        let hk = checked_vmess("🇭🇰HK¹⁺_1|12.3MB/s|GPT⁺|YT|NF|0%");
        assert_eq!(
            run_with_groups(&[checked_vmess("hk")], &[("hk", r"\bHK\b")])
                .unwrap_err()
                .to_string(),
            "Group tag \"hk\" collides with an existing outbound of that name"
        );
        assert_eq!(
            run_with_groups(slice::from_ref(&hk), &[("urltest-proxy", r"\bHK\b")])
                .unwrap_err()
                .to_string(),
            "Group tag \"urltest-proxy\" collides with an existing outbound of that name"
        );
        assert_eq!(
            run_with_groups(slice::from_ref(&hk), &[("proxy", r"\bHK\b")])
                .unwrap_err()
                .to_string(),
            "Group tag \"proxy\" collides with an existing outbound of that name"
        );
        assert_eq!(
            run_with_groups(&[checked_vmess("urltest-hk")], &[("hk", r"\bHK\b")])
                .unwrap_err()
                .to_string(),
            "Group tag \"urltest-hk\" collides with an existing outbound of that name"
        );
        assert_eq!(
            run_with_groups(&[hk], &[("hk", "HK"), ("hk", "HKG")])
                .unwrap_err()
                .to_string(),
            "Group tag \"hk\" collides with an existing outbound of that name"
        );

        let custom_collision = convert(
            &as_object(json!({ "proxies": [checked_vmess("node")] })),
            &Map::new(),
            &Options {
                variant: SingboxVariant::Upstream,
                outbound: Some(OutboundOptions {
                    group: vec![GroupSpec::parse("streaming=node").unwrap()],
                    selector: Some(SelectorOptions {
                        default: None,
                        tag: Some(vec!["streaming".to_owned()]),
                    }),
                    ..OutboundOptions::default()
                }),
            },
        )
        .unwrap_err();
        assert!(custom_collision.to_string().contains("collides"));
    }

    #[test]
    fn urltest_membership_and_no_urltest_exclusions() {
        let direct_only = convert(
            &Map::new(),
            &as_object(json!({ "outbounds": [{ "type": "direct", "tag": "direct-out" }] })),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(
            find_group(&direct_only.config, "urltest-proxy").unwrap()["outbounds"],
            json!(["direct-out"])
        );

        let mixed = convert(
            &as_object(json!({ "proxies": [checked_vmess("real-vmess")] })),
            &as_object(json!({
                "outbounds": [
                    { "type": "direct", "tag": "direct-out" },
                    { "type": "block", "tag": "blocked" },
                ],
            })),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(
            find_group(&mixed.config, "proxy").unwrap()["outbounds"],
            json!(["urltest-proxy", "real-vmess", "direct-out", "blocked"])
        );
        assert_eq!(
            find_group(&mixed.config, "urltest-proxy").unwrap()["outbounds"],
            json!(["real-vmess"])
        );

        let warp_input = as_object(json!({
            "outbounds": [],
            "endpoints": [{ "type": "wireguard", "tag": "warp" }],
        }));
        let default_race = convert(
            &as_object(json!({ "proxies": [checked_vmess("v-01")] })),
            &warp_input,
            &Options::default(),
        )
        .unwrap();
        assert_eq!(
            find_group(&default_race.config, "urltest-proxy").unwrap()["outbounds"],
            json!(["v-01", "warp"])
        );

        let excluded_group = convert(
            &as_object(json!({ "proxies": [checked_vmess("v-01")] })),
            &warp_input,
            &Options {
                variant: SingboxVariant::Upstream,
                outbound: Some(OutboundOptions {
                    no_urltest: vec!["warp".to_owned()],
                    group: vec![GroupSpec::parse("cf=warp|v-01").unwrap()],
                    ..OutboundOptions::default()
                }),
            },
        )
        .unwrap();
        assert_eq!(excluded_group.warnings, Vec::<String>::new());
        assert_eq!(
            find_group(&excluded_group.config, "urltest-cf").unwrap()["outbounds"],
            json!(["v-01"])
        );
        assert_eq!(
            find_group(&excluded_group.config, "cf").unwrap()["outbounds"],
            json!(["urltest-cf", "v-01", "warp"])
        );

        let fallback_group = convert(
            &as_object(json!({ "proxies": [checked_vmess("v-01")] })),
            &warp_input,
            &Options {
                variant: SingboxVariant::Upstream,
                outbound: Some(OutboundOptions {
                    no_urltest: vec!["warp".to_owned()],
                    group: vec![GroupSpec::parse("cf=warp").unwrap()],
                    ..OutboundOptions::default()
                }),
            },
        )
        .unwrap();
        assert!(find_group(&fallback_group.config, "urltest-cf").is_none());
        assert_eq!(
            find_group(&fallback_group.config, "cf").unwrap()["outbounds"],
            json!(["urltest-proxy", "warp"])
        );

        let missing_warn = convert(
            &as_object(json!({ "proxies": [checked_vmess("v-01")] })),
            &Map::new(),
            &Options {
                variant: SingboxVariant::Upstream,
                outbound: Some(OutboundOptions {
                    no_urltest: vec!["wrap".to_owned()],
                    ..OutboundOptions::default()
                }),
            },
        )
        .unwrap();
        assert_eq!(
            missing_warn.warnings,
            vec!["No outbound named \"wrap\" to exclude from URLTest"]
        );
    }

    #[test]
    fn hiddify_variant_end_to_end_with_domain_resolver() {
        let clash = as_object(json!({
            "proxies": [
                {
                    "name": "mieru-01",
                    "type": "mieru",
                    "server": "mieru.example.com",
                    "port-range": "2012-2022",
                    "transport": "TCP",
                    "username": "alice",
                    "password": "secret",
                    "ip-version": "ipv4-prefer",
                },
                {
                    "name": "sudoku-01",
                    "type": "sudoku",
                    "server": "1.2.3.4",
                    "port": 8443,
                    "key": "key",
                },
                {
                    "name": "sq-01",
                    "type": "shadowquic",
                    "server": "1.2.3.4",
                    "port": 443,
                    "username": "u",
                    "password": "p",
                },
                {
                    "name": "tt-01",
                    "type": "trusttunnel",
                    "server": "vpn.example.com",
                    "port": 443,
                    "username": "u",
                    "password": "p",
                },
                {
                    "name": "masque-01",
                    "type": "masque",
                    "server": "162.159.198.2",
                    "port": 443,
                    "private-key": "priv",
                    "ip": "172.16.0.2/32",
                },
                {
                    "name": "awg-01",
                    "type": "wireguard",
                    "private-key": "priv",
                    "public-key": "pub",
                    "ip": "10.0.0.2",
                    "server": "1.2.3.4",
                    "port": 51820,
                    "amnezia-wg-option": { "jc": 3, "s1": 10 },
                },
            ],
        }));

        let result = convert(
            &clash,
            &Map::new(),
            &Options {
                variant: SingboxVariant::Hiddify,
                outbound: Some(OutboundOptions {
                    domainresolver: Some(DomainResolverOptions {
                        tag: Some("dns-out".to_owned()),
                    }),
                    ..OutboundOptions::default()
                }),
            },
        )
        .unwrap();

        assert_eq!(result.warnings, Vec::<String>::new());
        let tags = tags_of(&result.config);
        for expected in ["mieru-01", "sudoku-01", "sq-01", "tt-01", "masque-01"] {
            assert!(tags.contains(&expected), "missing {expected} in {tags:?}");
        }
        let mieru = result.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["tag"] == "mieru-01")
            .unwrap();
        assert_eq!(
            mieru["domain_resolver"],
            json!({ "server": "dns-out", "strategy": "prefer_ipv4" })
        );
        assert_eq!(
            result.config["endpoints"],
            json!([{
                "type": "awg",
                "tag": "awg-01",
                "address": ["10.0.0.2/32"],
                "private_key": "priv",
                "awg": { "jc": 3, "s1": 10 },
                "peers": [{
                    "address": "1.2.3.4",
                    "port": 51820,
                    "public_key": "pub",
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                }],
            }])
        );
    }

    fn minimal_ss() -> Value {
        json!({
            "type": "ss",
            "name": "ss-01",
            "server": "198.51.100.5",
            "port": 8388,
            "cipher": "aes-256-gcm",
            "password": "ss-password-123",
        })
    }

    #[test]
    fn converts_minimal_ss_and_mixed_ss_vmess_with_udp_false() {
        let single = convert(
            &as_object(json!({ "proxies": [minimal_ss()] })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(single.warnings, Vec::<String>::new());
        assert_eq!(
            tags_of(&single.config),
            vec!["proxy", "urltest-proxy", "ss-01"]
        );
        assert_eq!(
            single.config["outbounds"][2],
            json!({
                "type": "shadowsocks",
                "tag": "ss-01",
                "server": "198.51.100.5",
                "server_port": 8388,
                "method": "aes-256-gcm",
                "password": "ss-password-123",
            })
        );

        let mixed = convert(
            &as_object(json!({ "proxies": [minimal_ss(), checked_vmess("vmess-01")] })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(
            tags_of(&mixed.config),
            vec!["proxy", "urltest-proxy", "ss-01", "vmess-01"]
        );
        assert_eq!(mixed.config["outbounds"][3]["type"], "vmess");

        let mut tcp_only = as_object(minimal_ss());
        tcp_only.insert("udp".to_owned(), json!(false));
        let tcp_res = convert(
            &as_object(json!({ "proxies": [Value::Object(tcp_only)] })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(tcp_res.config["outbounds"][2]["network"], "tcp");
    }

    #[test]
    fn matches_clash_yaml_fixture_to_sing_box_json_exactly() {
        let clash_text = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/clash.yaml"
        ))
        .unwrap();
        let expected_text = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/sing-box.json"
        ))
        .unwrap();
        let clash = as_object(parse_yaml(&clash_text).unwrap());
        let expected = as_object(serde_json::from_str(&expected_text).unwrap());

        let result = convert(&clash, &Map::new(), &Options::default()).unwrap();
        assert_eq!(result.warnings, Vec::<String>::new());
        assert_eq!(result.config, expected);
    }

    #[test]
    fn converts_all_eleven_minimal_clash_types_and_merges_minimal_singbox_config() {
        let clash_11 = as_object(json!({
            "proxies": [
                { "type": "anytls", "name": "anytls-01", "server": "198.51.100.1", "port": 443, "password": "pw" },
                { "type": "http", "name": "http-01", "server": "198.51.100.2", "port": 8080 },
                { "type": "hysteria", "name": "hysteria-01", "server": "198.51.100.3", "port": 36712, "protocol": "udp", "up": "50 Mbps", "down": "200 Mbps" },
                { "type": "hysteria2", "name": "hysteria2-01", "server": "198.51.100.4", "port": 443, "password": "pw" },
                minimal_ss(),
                { "type": "socks5", "name": "socks5-01", "server": "198.51.100.6", "port": 1080 },
                { "type": "ssh", "name": "ssh-01", "server": "198.51.100.7", "port": 22, "username": "root" },
                { "type": "trojan", "name": "trojan-01", "server": "198.51.100.8", "port": 443, "password": "pw" },
                { "type": "tuic", "name": "tuic-01", "server": "198.51.100.9", "port": 443, "uuid": "12345678-1234-1234-1234-123456789abc" },
                checked_vmess("vmess-01"),
                vless("vless-01"),
            ],
        }));

        let result = convert(&clash_11, &Map::new(), &Options::default()).unwrap();
        assert_eq!(result.warnings, Vec::<String>::new());
        let outbounds = result.config["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), 13);
        let types: Vec<&str> = outbounds
            .iter()
            .map(|entry| entry["type"].as_str().unwrap())
            .collect();
        for expected_type in [
            "selector",
            "urltest",
            "shadowsocks",
            "vmess",
            "vless",
            "trojan",
            "tuic",
            "socks",
            "http",
            "ssh",
            "hysteria",
            "hysteria2",
            "anytls",
        ] {
            assert!(
                types.contains(&expected_type),
                "missing {expected_type} in {types:?}"
            );
        }

        let singbox_11 = as_object(json!({
            "outbounds": [
                { "type": "anytls", "tag": "anytls-01", "server": "198.51.100.1", "server_port": 443, "password": "pw", "tls": { "enabled": true, "server_name": "example.com" } },
                { "type": "http", "tag": "http-01", "server": "198.51.100.2", "server_port": 8080 },
                { "type": "hysteria", "tag": "hysteria-01", "server": "198.51.100.3", "server_port": 36712, "up": "50 Mbps", "down": "200 Mbps", "tls": { "enabled": true, "server_name": "hysteria.example.com" } },
                { "type": "hysteria2", "tag": "hysteria2-01", "server": "198.51.100.4", "server_port": 443, "password": "pw", "tls": { "enabled": true, "server_name": "hy2.example.com" } },
                { "type": "shadowsocks", "tag": "ss-01", "server": "198.51.100.5", "server_port": 8388, "method": "aes-256-gcm", "password": "pw" },
                { "type": "socks", "tag": "socks5-01", "server": "198.51.100.6", "server_port": 1080 },
                { "type": "ssh", "tag": "ssh-01", "server": "198.51.100.7", "server_port": 22, "user": "root" },
                { "type": "trojan", "tag": "trojan-01", "server": "198.51.100.8", "server_port": 443, "password": "pw", "tls": { "enabled": true, "server_name": "trojan.example.com" } },
                { "type": "tuic", "tag": "tuic-01", "server": "198.51.100.9", "server_port": 443, "uuid": "12345678-1234-1234-1234-123456789abc", "tls": { "enabled": true, "server_name": "tuic.example.com" } },
                { "type": "vmess", "tag": "vmess-01", "server": "198.51.100.10", "server_port": 443, "uuid": "12345678-1234-1234-1234-123456789abc", "security": "auto", "alter_id": 0, "tls": { "enabled": true, "server_name": "vmess.example.com" } },
                { "type": "vless", "tag": "vless-01", "server": "198.51.100.11", "server_port": 443, "uuid": "12345678-1234-1234-1234-123456789abc", "tls": { "enabled": true, "server_name": "vless.example.com" } },
            ],
        }));
        let merged = convert(
            &as_object(json!({ "proxies": [minimal_ss()] })),
            &singbox_11,
            &Options::default(),
        )
        .unwrap();
        let merged_tags = tags_of(&merged.config);
        for expected_tag in [
            "ss-01",
            "anytls-01",
            "http-01",
            "hysteria-01",
            "hysteria2-01",
            "socks5-01",
            "ssh-01",
            "trojan-01",
            "tuic-01",
            "vmess-01",
            "vless-01",
        ] {
            assert!(
                merged_tags.contains(&expected_tag),
                "missing {expected_tag} in {merged_tags:?}"
            );
        }
    }

    #[test]
    fn trojan_fingerprint_pinning_e2e() {
        let trojan_hex = convert(
            &as_object(json!({
                "proxies": [{
                    "name": "pinned",
                    "type": "trojan",
                    "server": "1.2.3.4",
                    "port": 443,
                    "password": "pw",
                    "fingerprint": HEX,
                }],
            })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(trojan_hex.warnings, Vec::<String>::new());
        let tls = &trojan_hex.config["outbounds"][2]["tls"];
        assert_eq!(tls["certificate_sha256"], json!([BASE64]));
        assert!(tls.get("utls").is_none());
        assert!(tls.get("certificate").is_none());

        let trojan_colons = convert(
            &as_object(json!({
                "proxies": [{
                    "name": "home-01",
                    "type": "trojan",
                    "server": "1.2.3.4",
                    "port": 443,
                    "password": "pw",
                    "sni": "e.com",
                    "fingerprint": COLONS,
                }],
            })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(trojan_colons.warnings, Vec::<String>::new());
        assert_eq!(
            trojan_colons.config["outbounds"][2]["tls"],
            json!({ "enabled": true, "server_name": "e.com", "certificate_sha256": [BASE64] })
        );

        let trojan_bad_fp = convert(
            &as_object(json!({
                "proxies": [{
                    "name": "home-02",
                    "type": "trojan",
                    "server": "1.2.3.4",
                    "port": 443,
                    "password": "pw",
                    "sni": "e.com",
                    "fingerprint": "chrome",
                }],
            })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(
            trojan_bad_fp.config["outbounds"][2]["tls"],
            json!({ "enabled": true, "server_name": "e.com" })
        );
        assert!(
            trojan_bad_fp.warnings[0].contains("Dropped \"fingerprint\" from proxy \"home-02\"")
        );
    }

    #[test]
    fn tuic_anytls_and_ss_normalizations_e2e() {
        let tuic = convert(
            &as_object(json!({
                "proxies": [{
                    "name": "tuic-both",
                    "type": "tuic",
                    "server": "1.2.3.4",
                    "port": 443,
                    "uuid": "aaaaaaaa-bbbb-cccc-dddd-111111111111",
                    "udp-relay-mode": "native",
                    "udp-over-stream": true,
                }],
            })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(
            tuic.warnings,
            vec![
                "Dropped \"udp-relay-mode\" from proxy \"tuic-both\": sing-box refuses it alongside udp-over-stream"
            ]
        );

        let anytls = convert(
            &as_object(json!({
                "proxies": [{
                    "name": "anytls-tfo",
                    "type": "anytls",
                    "server": "1.2.3.4",
                    "port": 443,
                    "password": "pw",
                    "tfo": true,
                }],
            })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(
            anytls.warnings,
            vec![
                "Dropped \"tfo\" from proxy \"anytls-tfo\": sing-box refuses it on the AnyTLS outbound"
            ]
        );
        assert!(anytls.config["outbounds"][2].get("tcp_fast_open").is_none());

        let ss = convert(
            &as_object(json!({ "proxies": [minimal_ss()] })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(ss.warnings, Vec::<String>::new());
        assert!(ss.config["outbounds"][2].get("tls").is_none());
    }

    #[test]
    fn clash_direct_and_reject_proxies_stay_out_of_urltest_unless_alone() {
        let mixed = convert(
            &as_object(json!({
                "proxies": [
                    minimal_ss(),
                    { "name": "direct-out", "type": "direct" },
                    { "name": "blocked", "type": "reject" },
                ],
            })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(
            find_group(&mixed.config, "proxy").unwrap()["outbounds"],
            json!(["urltest-proxy", "ss-01", "direct-out", "blocked"])
        );
        assert_eq!(
            find_group(&mixed.config, "urltest-proxy").unwrap()["outbounds"],
            json!(["ss-01"])
        );

        let direct_only = convert(
            &as_object(json!({ "proxies": [{ "name": "direct-out", "type": "direct" }] })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(
            find_group(&direct_only.config, "urltest-proxy").unwrap()["outbounds"],
            json!(["direct-out"])
        );
    }

    #[test]
    fn accepts_float_integer_fields_for_ss_uot_and_masque_port() {
        let ss = convert(
            &as_object(json!({
                "proxies": [{
                    "name": "ss-float",
                    "type": "ss",
                    "server": "1.2.3.4",
                    "port": 8388,
                    "cipher": "aes-256-gcm",
                    "password": "pw",
                    "udp-over-tcp": true,
                    "udp-over-tcp-version": 2.0,
                }],
            })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(ss.warnings, Vec::<String>::new());
        assert_eq!(
            ss.config["outbounds"][2]["udp_over_tcp"],
            json!({ "enabled": true, "version": 2 })
        );

        let masque = convert(
            &as_object(json!({
                "proxies": [{
                    "name": "masque-float",
                    "type": "masque",
                    "server": "162.159.198.2",
                    "port": 443.0,
                    "private-key": "priv",
                    "ip": "172.16.0.2/32",
                }],
            })),
            &Map::new(),
            &Options {
                variant: SingboxVariant::Hiddify,
                ..Options::default()
            },
        )
        .unwrap();
        assert_eq!(masque.warnings, Vec::<String>::new());
        assert_eq!(
            masque.config["outbounds"][2]["device"]["endpoint_v4"],
            "162.159.198.2:443"
        );
    }

    #[test]
    fn normalizes_float_ports_matches_cjk_boundaries_and_preserves_valid_singbox_sections() {
        let float_res = convert(
            &as_object(json!({
                "proxies": [{
                    "name": "ss-f",
                    "type": "ss",
                    "server": "1.2.3.4",
                    "port": 443.0,
                    "cipher": "aes-256-gcm",
                    "password": "pw",
                }, {
                    "name": "vmess-f",
                    "type": "vmess",
                    "server": "1.2.3.4",
                    "port": 8443.0,
                    "uuid": "12345678-1234-1234-1234-123456789abc",
                    "alterId": 0.0,
                    "cipher": "auto",
                }],
            })),
            &Map::new(),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(float_res.config["outbounds"][2]["server_port"], json!(443));
        assert!(float_res.config["outbounds"][2]["server_port"].is_u64());
        assert_eq!(float_res.config["outbounds"][3]["server_port"], json!(8443));
        assert!(float_res.config["outbounds"][3]["server_port"].is_u64());
        assert!(float_res.config["outbounds"][3]["alter_id"].is_u64());

        let cjk_hk = checked_vmess("香港HK节点");
        let suffix_hk = checked_vmess("🇺🇸US¹-HK⁰");
        let hkg = checked_vmess("HKG");
        let grouped = run_with_groups(
            &[cjk_hk.clone(), suffix_hk, hkg],
            &[("hk", r"(?<!-)\bHK\b")],
        )
        .unwrap();
        assert_eq!(
            find_group(&grouped, "urltest-hk").unwrap()["outbounds"],
            json!([cjk_hk["name"]])
        );

        let partial = convert(
            &as_object(json!({ "proxies": [minimal_ss()] })),
            &as_object(json!({
                "dns": { "servers": [{ "tag": "dns" }] },
                "log": { "level": "warn" },
                "endpoints": Value::Null,
            })),
            &Options::default(),
        )
        .unwrap();
        assert_eq!(partial.config["dns"]["servers"][0]["tag"], "dns");
        assert_eq!(partial.config["log"]["level"], "warn");
        assert!(
            partial
                .warnings
                .iter()
                .any(|w| w.contains("Ignoring invalid sing-box \"endpoints\" section"))
        );

        let excluded_with_direct = convert(
            &Map::new(),
            &as_object(json!({
                "outbounds": [{ "type": "direct", "tag": "direct-out" }],
                "endpoints": [{ "type": "wireguard", "tag": "warp" }],
            })),
            &Options {
                variant: SingboxVariant::Upstream,
                outbound: Some(OutboundOptions {
                    no_urltest: vec!["warp".to_owned()],
                    ..OutboundOptions::default()
                }),
            },
        )
        .unwrap();
        assert_eq!(
            find_group(&excluded_with_direct.config, "urltest-proxy").unwrap()["outbounds"],
            json!(["direct-out"])
        );

        let all_excluded = convert(
            &Map::new(),
            &as_object(json!({
                "endpoints": [{ "type": "wireguard", "tag": "warp" }],
            })),
            &Options {
                variant: SingboxVariant::Upstream,
                outbound: Some(OutboundOptions {
                    no_urltest: vec!["warp".to_owned()],
                    ..OutboundOptions::default()
                }),
            },
        )
        .unwrap_err();
        assert_eq!(all_excluded, ConvertError::NoUrltestMembers);
    }

    #[test]
    fn converts_yaml_explicit_null_flow_and_skips_null_required_fields() {
        let yaml = "
proxies:
  - name: vless-flow-null
    type: vless
    server: 198.51.100.11
    port: 443
    uuid: 12345678-1234-1234-1234-123456789abc
    network: xhttp
    tls: false
    flow: null
    xhttp-opts:
      mode: auto
  - name: vless-flow-empty
    type: vless
    server: 198.51.100.12
    port: 443
    uuid: 12345678-1234-1234-1234-123456789abc
    network: xhttp
    tls: false
    flow:
    xhttp-opts:
      mode: auto
  - name: null
    type: vless
    server: 198.51.100.13
    port: 443
    uuid: 12345678-1234-1234-1234-123456789abc
  - name: vless-null-uuid
    type: vless
    server: 198.51.100.14
    port: 443
    uuid: null
  - name: vless-null-port
    type: vless
    server: 198.51.100.15
    port: null
    uuid: 12345678-1234-1234-1234-123456789abc
  - name: vmess-null-alter-id
    type: vmess
    server: 198.51.100.16
    port: 443
    uuid: 12345678-1234-1234-1234-123456789abc
    alterId: null
    cipher: auto
";
        let clash = as_object(parse_yaml(yaml).unwrap());
        let result = convert(
            &clash,
            &Map::new(),
            &Options {
                variant: SingboxVariant::Hiddify,
                outbound: None,
            },
        )
        .unwrap();

        assert_eq!(
            tags_of(&result.config),
            vec![
                "proxy",
                "urltest-proxy",
                "vless-flow-null",
                "vless-flow-empty"
            ]
        );
        for entry in &result.config["outbounds"].as_array().unwrap()[2..] {
            assert!(entry.get("flow").is_none());
            assert!(entry.get("tls").is_none());
        }
        assert_eq!(result.warnings.len(), 4);
        assert!(result.warnings[0].contains("name: expected string"));
        assert!(result.warnings[1].contains("uuid: missing required string"));
        assert!(result.warnings[2].contains("port: missing required number"));
        assert!(result.warnings[3].contains("alterId: expected number"));
    }
}
