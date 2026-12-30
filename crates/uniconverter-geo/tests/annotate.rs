//! Integration tests for annotating canonical IR entry countries.

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use uniconverter_core::ir::{ShadowTlsProxy, ShadowsocksProxy};
    use uniconverter_core::{IrDocument, IrNode, IrProtocol, TlsOptions};
    use uniconverter_geo::{
        CountryLookup, EntryGeoOptions, HostResolver, ResolveFuture, annotate_entry_geo,
    };

    fn ss_node(tag: &str, server: Option<&str>, port: Option<u16>, detour: Option<&str>) -> IrNode {
        let mut node = IrNode::new(
            tag,
            IrProtocol::Shadowsocks(ShadowsocksProxy {
                server: server.map(str::to_owned),
                port,
                cipher: "aes-256-gcm".to_owned(),
                password: "pw".to_owned(),
                plugin: None,
                udp_over_tcp: None,
                multiplex: None,
            }),
        );
        node.dial.detour = detour.map(str::to_owned);
        node
    }

    fn shadowtls_node(tag: &str, server: &str, auxiliary: bool) -> IrNode {
        let mut node = IrNode::new(
            tag,
            IrProtocol::ShadowTls(ShadowTlsProxy {
                server: server.to_owned(),
                port: 443,
                version: 3,
                password: Some("spw".to_owned()),
                tls: TlsOptions {
                    enabled: true,
                    server_name: Some("sni.example".to_owned()),
                    ..TlsOptions::default()
                },
            }),
        );
        node.auxiliary = auxiliary;
        node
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

    fn node_tags(doc: &IrDocument) -> Vec<&str> {
        doc.nodes.iter().map(|node| node.tag.as_str()).collect()
    }

    #[tokio::test]
    async fn annotates_ip_literals_without_dns_and_deduplicates_hosts() {
        let mut doc = IrDocument {
            nodes: vec![
                ss_node("v4", Some("203.0.113.7"), Some(8388), None),
                ss_node("v6", Some("2001:db8::1"), Some(8388), None),
                ss_node("a", Some("relay.example.com"), Some(8388), None),
                ss_node("b", Some("relay.example.com"), Some(8388), None),
                ss_node("c", Some("other.example.com"), Some(8388), None),
            ],
        };
        let locate = default_locate();
        let resolver = TableResolver::from_pairs(&[
            ("relay.example.com", "198.51.100.9"),
            ("other.example.com", "203.0.113.7"),
        ]);

        let warnings = annotate_entry_geo(
            &mut doc,
            &EntryGeoOptions {
                locate: &locate,
                resolver: Some(&resolver),
                concurrency: None,
            },
        )
        .await;

        assert_eq!(warnings, Vec::<String>::new());
        assert_eq!(resolver.calls(), 2);
        assert_eq!(
            node_tags(&doc),
            vec!["v4|IN-JP", "v6|IN-SG", "a|IN-HK", "b|IN-HK", "c|IN-JP"]
        );
    }

    #[tokio::test]
    async fn resolves_and_renames_paired_auxiliary_shadowtls_shell() {
        let mut doc = IrDocument {
            nodes: vec![
                ss_node("ss-1", None, None, Some("ss-1-shadowtls")),
                shadowtls_node("ss-1-shadowtls", "shell.example.com", true),
                ss_node(
                    "ss-custom",
                    Some("198.51.100.9"),
                    Some(8388),
                    Some("outer-tls"),
                ),
                shadowtls_node("outer-tls", "203.0.113.7", true),
                ss_node("exit", Some("198.51.100.9"), Some(8388), Some("ss-1")),
            ],
        };
        let locate = default_locate();
        let resolver = TableResolver::from_pairs(&[("shell.example.com", "203.0.113.7")]);

        let warnings = annotate_entry_geo(
            &mut doc,
            &EntryGeoOptions {
                locate: &locate,
                resolver: Some(&resolver),
                concurrency: None,
            },
        )
        .await;

        assert_eq!(warnings, Vec::<String>::new());
        assert_eq!(resolver.calls(), 1);
        assert_eq!(
            node_tags(&doc),
            vec![
                "ss-1|IN-JP",
                "ss-1|IN-JP-shadowtls",
                "ss-custom|IN-JP",
                "outer-tls",
                "exit|IN-HK",
            ]
        );
        assert_eq!(
            doc.nodes[0].dial.detour.as_deref(),
            Some("ss-1|IN-JP-shadowtls")
        );
        assert_eq!(doc.nodes[2].dial.detour.as_deref(), Some("outer-tls"));
        assert_eq!(doc.nodes[4].dial.detour.as_deref(), Some("ss-1|IN-JP"));
    }

    #[tokio::test]
    async fn rewrites_multihop_non_auxiliary_detour_chains() {
        let mut doc = IrDocument {
            nodes: vec![
                ss_node("relay", Some("203.0.113.7"), Some(8388), None),
                ss_node(
                    "mid-missing",
                    Some("nope.example.com"),
                    Some(8388),
                    Some("relay"),
                ),
                ss_node(
                    "mid-ok",
                    Some("198.51.100.9"),
                    Some(8388),
                    Some("mid-missing"),
                ),
                ss_node("exit", Some("2001:db8::1"), Some(8388), Some("mid-ok")),
            ],
        };
        let locate = default_locate();
        let resolver = TableResolver::from_pairs(&[]);

        let warnings = annotate_entry_geo(
            &mut doc,
            &EntryGeoOptions {
                locate: &locate,
                resolver: Some(&resolver),
                concurrency: None,
            },
        )
        .await;

        assert_eq!(
            warnings,
            vec!["Could not resolve entry host \"nope.example.com\""]
        );
        assert_eq!(
            node_tags(&doc),
            vec!["relay|IN-JP", "mid-missing", "mid-ok|IN-HK", "exit|IN-SG"]
        );
        assert_eq!(doc.nodes[1].dial.detour.as_deref(), Some("relay|IN-JP"));
        assert_eq!(doc.nodes[2].dial.detour.as_deref(), Some("mid-missing"));
        assert_eq!(doc.nodes[3].dial.detour.as_deref(), Some("mid-ok|IN-HK"));
    }

    #[tokio::test]
    async fn avoids_ambiguous_detour_and_shell_renames_for_duplicate_tags() {
        let mut doc = IrDocument {
            nodes: vec![
                ss_node(
                    "dup",
                    Some("203.0.113.7"),
                    Some(8388),
                    Some("dup-shadowtls"),
                ),
                shadowtls_node("dup-shadowtls", "203.0.113.7", true),
                ss_node("dup", Some("198.51.100.9"), Some(8388), None),
                ss_node("consumer", Some("2001:db8::1"), Some(8388), Some("dup")),
                ss_node("half", Some("203.0.113.7"), Some(8388), None),
                ss_node("half", Some("missing.example.com"), Some(8388), None),
                ss_node(
                    "half-consumer",
                    Some("2001:db8::1"),
                    Some(8388),
                    Some("half"),
                ),
                ss_node("same", Some("203.0.113.7"), Some(8388), None),
                ss_node("same", Some("203.0.113.7"), Some(8388), None),
                ss_node(
                    "same-consumer",
                    Some("2001:db8::1"),
                    Some(8388),
                    Some("same"),
                ),
            ],
        };
        let locate = default_locate();
        let resolver = TableResolver::from_pairs(&[]);

        let warnings = annotate_entry_geo(
            &mut doc,
            &EntryGeoOptions {
                locate: &locate,
                resolver: Some(&resolver),
                concurrency: None,
            },
        )
        .await;

        assert_eq!(
            warnings,
            vec!["Could not resolve entry host \"missing.example.com\""]
        );
        assert_eq!(doc.nodes[0].tag, "dup|IN-JP");
        assert_eq!(doc.nodes[1].tag, "dup-shadowtls");
        assert_eq!(doc.nodes[0].dial.detour.as_deref(), Some("dup-shadowtls"));
        assert_eq!(doc.nodes[2].tag, "dup|IN-HK");
        assert_eq!(doc.nodes[3].dial.detour.as_deref(), Some("dup"));
        assert_eq!(doc.nodes[4].tag, "half|IN-JP");
        assert_eq!(doc.nodes[5].tag, "half");
        assert_eq!(doc.nodes[6].dial.detour.as_deref(), Some("half"));
        assert_eq!(doc.nodes[7].tag, "same|IN-JP");
        assert_eq!(doc.nodes[8].tag, "same|IN-JP");
        assert_eq!(doc.nodes[9].dial.detour.as_deref(), Some("same|IN-JP"));
    }

    #[tokio::test]
    async fn warns_on_missing_dns_and_country_and_skips_hostless_nodes() {
        let mut doc = IrDocument {
            nodes: vec![
                IrNode::new("direct-out", IrProtocol::Direct),
                IrNode::new("block-out", IrProtocol::Block),
                ss_node("unresolvable", Some("nope.example.com"), Some(8388), None),
                ss_node("private", Some("10.0.0.1"), Some(8388), None),
                ss_node("fine", Some("203.0.113.7"), Some(8388), None),
            ],
        };
        let locate = default_locate();
        let resolver = TableResolver::from_pairs(&[]);

        let warnings = annotate_entry_geo(
            &mut doc,
            &EntryGeoOptions {
                locate: &locate,
                resolver: Some(&resolver),
                concurrency: None,
            },
        )
        .await;

        assert_eq!(
            node_tags(&doc),
            vec![
                "direct-out",
                "block-out",
                "unresolvable",
                "private",
                "fine|IN-JP"
            ]
        );
        assert_eq!(
            warnings,
            vec![
                "Could not resolve entry host \"nope.example.com\"",
                "No entry country for \"10.0.0.1\" (10.0.0.1)",
            ]
        );
    }

    #[tokio::test]
    async fn ignores_empty_document_and_handles_concurrency_bounds() {
        let mut empty = IrDocument::default();
        let locate = CountingLocate(AtomicUsize::new(0));
        assert_eq!(
            annotate_entry_geo(
                &mut empty,
                &EntryGeoOptions {
                    locate: &locate,
                    resolver: None,
                    concurrency: None,
                },
            )
            .await,
            Vec::<String>::new()
        );
        assert_eq!(locate.0.load(Ordering::Relaxed), 0);

        let locate = default_locate();
        let resolver = TableResolver::from_pairs(&[]);
        let mut many = IrDocument {
            nodes: (0..25)
                .map(|i| ss_node(&format!("n{i}"), Some(&format!("h{i}")), Some(8388), None))
                .collect(),
        };
        assert_eq!(
            annotate_entry_geo(
                &mut many,
                &EntryGeoOptions {
                    locate: &locate,
                    resolver: Some(&resolver),
                    concurrency: Some(4),
                },
            )
            .await
            .len(),
            25
        );

        let resolver_zero = TableResolver::from_pairs(&[]);
        let mut few = IrDocument {
            nodes: (0..3)
                .map(|i| ss_node(&format!("z{i}"), Some(&format!("zh{i}")), Some(8388), None))
                .collect(),
        };
        assert_eq!(
            annotate_entry_geo(
                &mut few,
                &EntryGeoOptions {
                    locate: &locate,
                    resolver: Some(&resolver_zero),
                    concurrency: Some(0),
                },
            )
            .await
            .len(),
            3
        );
        assert_eq!(resolver_zero.calls(), 3);
    }

    async fn annotate_parsed(
        input: &str,
        source: &str,
        format: uniconverter_core::Format,
        locate: &impl CountryLookup,
        resolver: &TableResolver,
    ) -> IrDocument {
        let mut doc = uniconverter_core::parse_input(input, source, Some(format))
            .unwrap()
            .document;
        let warnings = annotate_entry_geo(
            &mut doc,
            &EntryGeoOptions {
                locate,
                resolver: Some(resolver),
                concurrency: None,
            },
        )
        .await;
        assert_eq!(warnings, Vec::<String>::new());
        doc
    }

    #[tokio::test]
    async fn annotates_non_clash_parsed_uri_xray_and_singbox_ir_with_detours() {
        let locate = default_locate();
        let resolver = TableResolver::from_pairs(&[
            ("stls-entry.example.com", "203.0.113.7"),
            ("xray-relay.example.com", "198.51.100.9"),
            ("xray-exit.example.com", "2001:db8::1"),
            ("sb-stls.example.com", "203.0.113.7"),
            ("sb-relay.example.com", "198.51.100.9"),
        ]);

        let uri_input = "ss://YWVzLTI1Ni1nY206cHc=@stls-entry.example.com:443/?plugin=shadow-tls%3Bhost%3Dwww.example%3Bpassword%3Dspw%3Bversion%3D3#uri-ss\n";
        let uri_doc = annotate_parsed(
            uri_input,
            "sub.uri",
            uniconverter_core::Format::Uri,
            &locate,
            &resolver,
        )
        .await;
        assert_eq!(
            node_tags(&uri_doc),
            vec!["uri-ss|IN-JP", "uri-ss|IN-JP-shadowtls"]
        );
        assert_eq!(
            uri_doc.nodes[0].dial.detour.as_deref(),
            Some("uri-ss|IN-JP-shadowtls")
        );

        let xray_input = r#"{
            "outbounds": [
                {
                    "tag": "xr-relay",
                    "protocol": "shadowsocks",
                    "settings": { "servers": [{ "address": "xray-relay.example.com", "port": 8388, "method": "aes-256-gcm", "password": "pw" }] }
                },
                {
                    "tag": "xr-exit",
                    "protocol": "trojan",
                    "proxySettings": { "tag": "xr-relay" },
                    "settings": { "servers": [{ "address": "xray-exit.example.com", "port": 443, "password": "tpw" }] }
                }
            ]
        }"#;
        let xray_doc = annotate_parsed(
            xray_input,
            "xray.json",
            uniconverter_core::Format::Xray,
            &locate,
            &resolver,
        )
        .await;
        assert_eq!(
            node_tags(&xray_doc),
            vec!["xr-relay|IN-HK", "xr-exit|IN-SG"]
        );
        assert_eq!(
            xray_doc.nodes[1].dial.detour.as_deref(),
            Some("xr-relay|IN-HK")
        );

        let sb_input = r#"{
            "outbounds": [
                { "type": "shadowtls", "tag": "sb-ss-shadowtls", "server": "sb-stls.example.com", "server_port": 443, "version": 3, "password": "spw", "tls": { "enabled": true, "server_name": "www.example" } },
                { "type": "shadowsocks", "tag": "sb-ss", "detour": "sb-ss-shadowtls", "method": "aes-256-gcm", "password": "pw" },
                { "type": "trojan", "tag": "sb-chain", "server": "sb-relay.example.com", "server_port": 443, "password": "tpw", "detour": "sb-ss", "tls": { "enabled": true, "server_name": "sb-relay.example.com" } }
            ]
        }"#;
        let sb_doc = annotate_parsed(
            sb_input,
            "sb.json",
            uniconverter_core::Format::SingBox,
            &locate,
            &resolver,
        )
        .await;
        assert_eq!(
            node_tags(&sb_doc),
            vec!["sb-ss|IN-JP-shadowtls", "sb-ss|IN-JP", "sb-chain|IN-HK"]
        );
        assert_eq!(
            sb_doc.nodes[1].dial.detour.as_deref(),
            Some("sb-ss|IN-JP-shadowtls")
        );
        assert_eq!(sb_doc.nodes[2].dial.detour.as_deref(), Some("sb-ss|IN-JP"));
    }
}
