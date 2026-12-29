//! Integration tests for annotating Clash proxy entry countries.

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use clash2sing_box_core::convert;
    use clash2sing_box_core::options::{
        DomainResolverOptions, Options, OutboundOptions, SingboxVariant,
    };
    use clash2sing_box_geo::{
        CountryLookup, EntryGeoOptions, HostResolver, ResolveFuture, annotate_entry_geo,
    };
    use serde_json::{Map, Value, json};

    fn proxy(name: &str, server: &str) -> Value {
        json!({
            "name": name,
            "type": "ss",
            "server": server,
            "port": 8388,
            "cipher": "aes-256-gcm",
            "password": "pw",
        })
    }

    fn default_locate() -> impl CountryLookup {
        let table: HashMap<IpAddr, &'static str> = HashMap::from([
            ("203.0.113.7".parse().unwrap(), "JP"),
            ("198.51.100.9".parse().unwrap(), "HK"),
            ("2001:db8::1".parse().unwrap(), "SG"),
        ]);
        move |address: IpAddr| table.get(&address).map(|code| (*code).to_owned())
    }

    struct TableResolver {
        table: HashMap<String, IpAddr>,
        calls: AtomicUsize,
    }

    impl TableResolver {
        fn from_pairs(pairs: &[(&str, &str)]) -> Self {
            let table = pairs
                .iter()
                .map(|(host, ip)| ((*host).to_owned(), ip.parse().unwrap()))
                .collect();
            Self {
                table,
                calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl HostResolver for TableResolver {
        fn resolve<'a>(&'a self, host: &'a str) -> ResolveFuture<'a> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let result = self.table.get(host).copied();
            Box::pin(async move { result })
        }
    }

    struct CountingLocate(AtomicUsize);

    impl CountryLookup for CountingLocate {
        fn lookup(&self, _address: IpAddr) -> Option<String> {
            self.0.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    fn proxy_names(clash: &Value) -> Vec<&str> {
        clash["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap())
            .collect()
    }

    #[tokio::test]
    async fn appends_entry_country_for_literal_ipv4() {
        let mut clash = json!({ "proxies": [proxy("🇺🇸US¹⁺_1|5.0MB/s", "203.0.113.7")] });
        let locate = default_locate();
        let warnings = annotate_entry_geo(
            &mut clash,
            &EntryGeoOptions {
                locate: &locate,
                resolver: None,
                concurrency: None,
            },
        )
        .await;

        assert_eq!(clash["proxies"][0]["name"], "🇺🇸US¹⁺_1|5.0MB/s|IN-JP");
        assert_eq!(warnings, Vec::<String>::new());
    }

    #[tokio::test]
    async fn resolves_hostname_before_lookup() {
        let mut clash = json!({ "proxies": [proxy("node-1", "relay.example.com")] });
        let locate = default_locate();
        let resolver = TableResolver::from_pairs(&[("relay.example.com", "198.51.100.9")]);
        let warnings = annotate_entry_geo(
            &mut clash,
            &EntryGeoOptions {
                locate: &locate,
                resolver: Some(&resolver),
                concurrency: None,
            },
        )
        .await;

        assert_eq!(clash["proxies"][0]["name"], "node-1|IN-HK");
        assert_eq!(warnings, Vec::<String>::new());
    }

    #[tokio::test]
    async fn handles_ipv6_server_without_resolving() {
        let mut clash = json!({ "proxies": [proxy("node-v6", "2001:db8::1")] });
        let locate = default_locate();
        let resolver = TableResolver::from_pairs(&[]);
        annotate_entry_geo(
            &mut clash,
            &EntryGeoOptions {
                locate: &locate,
                resolver: Some(&resolver),
                concurrency: None,
            },
        )
        .await;

        assert_eq!(clash["proxies"][0]["name"], "node-v6|IN-SG");
        assert_eq!(resolver.calls(), 0);
    }

    #[tokio::test]
    async fn resolves_each_distinct_host_once() {
        let mut clash = json!({
            "proxies": [
                proxy("a", "relay.example.com"),
                proxy("b", "relay.example.com"),
                proxy("c", "other.example.com"),
            ],
        });
        let locate = default_locate();
        let resolver = TableResolver::from_pairs(&[
            ("relay.example.com", "203.0.113.7"),
            ("other.example.com", "203.0.113.7"),
        ]);
        annotate_entry_geo(
            &mut clash,
            &EntryGeoOptions {
                locate: &locate,
                resolver: Some(&resolver),
                concurrency: None,
            },
        )
        .await;

        assert_eq!(resolver.calls(), 2);
        assert_eq!(proxy_names(&clash), vec!["a|IN-JP", "b|IN-JP", "c|IN-JP"]);
    }

    #[tokio::test]
    async fn leaves_node_alone_and_warns_when_dns_fails() {
        let mut clash = json!({
            "proxies": [
                proxy("unresolvable", "nope.example.com"),
                proxy("fine", "203.0.113.7"),
            ],
        });
        let locate = default_locate();
        let resolver = TableResolver::from_pairs(&[]);
        let warnings = annotate_entry_geo(
            &mut clash,
            &EntryGeoOptions {
                locate: &locate,
                resolver: Some(&resolver),
                concurrency: None,
            },
        )
        .await;

        assert_eq!(proxy_names(&clash), vec!["unresolvable", "fine|IN-JP"]);
        assert_eq!(
            warnings,
            vec!["Could not resolve entry host \"nope.example.com\""]
        );
    }

    #[tokio::test]
    async fn leaves_node_alone_and_warns_when_database_has_no_country() {
        let mut clash = json!({ "proxies": [proxy("private", "10.0.0.1")] });
        let locate = default_locate();
        let warnings = annotate_entry_geo(
            &mut clash,
            &EntryGeoOptions {
                locate: &locate,
                resolver: None,
                concurrency: None,
            },
        )
        .await;

        assert_eq!(clash["proxies"][0]["name"], "private");
        assert_eq!(
            warnings,
            vec!["No entry country for \"10.0.0.1\" (10.0.0.1)"]
        );
    }

    #[tokio::test]
    async fn skips_entry_that_is_not_an_identifiable_proxy() {
        let mut clash = json!({
            "proxies": [
                { "server": "203.0.113.7" },
                proxy("good", "203.0.113.7"),
            ],
        });
        let locate = default_locate();
        let warnings = annotate_entry_geo(
            &mut clash,
            &EntryGeoOptions {
                locate: &locate,
                resolver: None,
                concurrency: None,
            },
        )
        .await;

        assert_eq!(clash["proxies"][1]["name"], "good|IN-JP");
        assert_eq!(warnings, Vec::<String>::new());
    }

    #[tokio::test]
    async fn does_nothing_for_non_clash_or_empty_inputs() {
        let cases = [
            json!({}),
            json!({ "proxies": [] }),
            json!({ "outbounds": [] }),
            Value::Null,
        ];
        for mut clash in cases {
            let locate = CountingLocate(AtomicUsize::new(0));
            let warnings = annotate_entry_geo(
                &mut clash,
                &EntryGeoOptions {
                    locate: &locate,
                    resolver: None,
                    concurrency: None,
                },
            )
            .await;
            assert_eq!(warnings, Vec::<String>::new());
            assert_eq!(locate.0.load(Ordering::Relaxed), 0);
        }
    }

    #[tokio::test]
    async fn visits_every_host_when_more_than_concurrency_limit() {
        let proxies: Vec<Value> = (0..25)
            .map(|index| proxy(&format!("n{index}"), &format!("h{index}")))
            .collect();
        let mut clash = json!({ "proxies": proxies });
        let locate = default_locate();
        let resolver = TableResolver::from_pairs(&[]);
        let warnings = annotate_entry_geo(
            &mut clash,
            &EntryGeoOptions {
                locate: &locate,
                resolver: Some(&resolver),
                concurrency: Some(4),
            },
        )
        .await;

        assert_eq!(warnings.len(), 25);
    }

    #[tokio::test]
    async fn clamps_zero_concurrency_to_one() {
        let proxies: Vec<Value> = (0..3)
            .map(|index| proxy(&format!("n{index}"), &format!("h{index}")))
            .collect();
        let mut clash = json!({ "proxies": proxies });
        let locate = default_locate();
        let resolver = TableResolver::from_pairs(&[]);
        let warnings = annotate_entry_geo(
            &mut clash,
            &EntryGeoOptions {
                locate: &locate,
                resolver: Some(&resolver),
                concurrency: Some(0),
            },
        )
        .await;

        assert_eq!(warnings.len(), 3);
        assert_eq!(resolver.calls(), 3);
    }

    fn hiddify_clash_fixture() -> Value {
        json!({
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
        })
    }

    #[tokio::test]
    async fn hiddify_variant_end_to_end_with_domain_resolver_and_entry_geo() {
        let mut clash = hiddify_clash_fixture();

        let resolver = TableResolver::from_pairs(&[
            ("mieru.example.com", "1.2.3.4"),
            ("vpn.example.com", "1.2.3.4"),
        ]);
        let us_ip: IpAddr = "162.159.198.2".parse().unwrap();
        let locate =
            move |address: IpAddr| Some(if address == us_ip { "US" } else { "JP" }.to_owned());

        let geo_warnings = annotate_entry_geo(
            &mut clash,
            &EntryGeoOptions {
                locate: &locate,
                resolver: Some(&resolver),
                concurrency: None,
            },
        )
        .await;
        assert_eq!(geo_warnings, Vec::<String>::new());

        let Value::Object(clash_map) = clash else {
            panic!("expected object");
        };
        let converted = convert(
            &clash_map,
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

        assert_eq!(converted.warnings, Vec::<String>::new());
        let outbounds = converted.config["outbounds"].as_array().unwrap();
        let mieru = outbounds
            .iter()
            .find(|entry| entry["tag"] == "mieru-01|IN-JP")
            .unwrap();
        assert_eq!(mieru["type"], "mieru");
        assert_eq!(
            mieru["domain_resolver"],
            json!({ "server": "dns-out", "strategy": "prefer_ipv4" })
        );

        let tags: Vec<&str> = outbounds
            .iter()
            .map(|entry| entry["tag"].as_str().unwrap())
            .collect();
        for expected in [
            "mieru-01|IN-JP",
            "sudoku-01|IN-JP",
            "sq-01|IN-JP",
            "tt-01|IN-JP",
            "masque-01|IN-US",
        ] {
            assert!(tags.contains(&expected), "missing {expected} in {tags:?}");
        }
        assert_eq!(
            converted.config["endpoints"],
            json!([{
                "type": "awg",
                "tag": "awg-01|IN-JP",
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

    #[tokio::test]
    async fn rewrites_dialer_proxy_references_after_annotation() {
        let mut exit = proxy("exit", "198.51.100.9");
        exit["dialer-proxy"] = json!("relay");
        let mut clash = json!({
            "proxies": [proxy("relay", "203.0.113.7"), exit],
        });
        let locate = default_locate();
        let warnings = annotate_entry_geo(
            &mut clash,
            &EntryGeoOptions {
                locate: &locate,
                resolver: None,
                concurrency: None,
            },
        )
        .await;

        assert_eq!(warnings, Vec::<String>::new());
        assert_eq!(clash["proxies"][0]["name"], "relay|IN-JP");
        assert_eq!(clash["proxies"][1]["name"], "exit|IN-HK");
        assert_eq!(clash["proxies"][1]["dialer-proxy"], "relay|IN-JP");
    }
}
