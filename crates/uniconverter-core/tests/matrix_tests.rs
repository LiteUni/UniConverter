//! End-to-end cross-format transpilation matrix tests across all six UniConverter dialects.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use uniconverter_core::ir::{
        AmneziaWgOptions, IrDocument, IrNode, IrProtocol, RealityOptions, ShadowTlsProxy,
        ShadowsocksProxy, TlsOptions, Transport, VlessProxy, WireGuardPeer, WireGuardProxy,
        XhttpDownloadSettings, XhttpMode, XhttpTransport,
    };
    use uniconverter_core::{EmitOptions, Format, emit_document, parse_input};

    fn round_trip_hop(doc: &IrDocument, target: Format, options: &EmitOptions) -> IrDocument {
        let emitted = emit_document(doc, target, options).unwrap();
        assert!(
            emitted.warnings.is_empty(),
            "unexpected emit warnings for {target}: {:?}\ncontent:\n{}",
            emitted.warnings,
            emitted.content
        );
        let parsed = parse_input(&emitted.content, "hop", Some(target)).unwrap();
        assert!(
            parsed.warnings.is_empty(),
            "unexpected parse warnings for {target}: {:?}\ncontent:\n{}",
            parsed.warnings,
            emitted.content
        );
        parsed.document
    }

    #[test]
    fn chains_clash_to_singbox_to_xray_to_uri_to_clash_preserving_ir() {
        let clash = r#"
proxies:
  - name: ss-plain
    type: ss
    server: 198.51.100.1
    port: 8388
    cipher: aes-256-gcm
    password: secret-password
  - name: vless-ws-tls
    type: vless
    server: ws.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    sni: ws.example.com
    client-fingerprint: chrome
    alpn:
      - http/1.1
    network: ws
    ws-opts:
      path: /ray
      headers:
        Host: cdn.example.com
  - name: vless-reality
    type: vless
    server: real.example.com
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
    flow: xtls-rprx-vision
    tls: true
    sni: www.example.com
    client-fingerprint: firefox
    reality-opts:
      public-key: pubkey-base64url
      short-id: "01ab"
  - name: trojan-ws
    type: trojan
    server: tr.example.com
    port: 443
    password: trojan-password
    sni: tr.example.com
    client-fingerprint: safari
    network: ws
    ws-opts:
      path: /tr
      headers:
        Host: tr.example.com
  - name: hy2-salamander
    type: hysteria2
    server: hy2.example.com
    port: 8443
    password: hy2-password
    sni: hy2.example.com
    alpn:
      - h3
    obfs: salamander
    obfs-password: obfs-secret
"#;
        let opts = EmitOptions::default();
        let initial = parse_input(clash, "chain.yaml", Some(Format::Clash)).unwrap();
        assert!(
            initial.warnings.is_empty(),
            "unexpected initial warnings: {:?}",
            initial.warnings
        );

        let after_sb = round_trip_hop(&initial.document, Format::SingBox, &opts);
        let after_xray = round_trip_hop(&after_sb, Format::Xray, &opts);
        let after_uri = round_trip_hop(&after_xray, Format::Uri, &opts);
        let after_clash = round_trip_hop(&after_uri, Format::Clash, &opts);

        assert_eq!(after_sb, initial.document, "Clash -> SingBox IR drift");
        assert_eq!(after_xray, initial.document, "SingBox -> Xray IR drift");
        assert_eq!(after_uri, initial.document, "Xray -> Uri IR drift");
        assert_eq!(after_clash, initial.document, "Uri -> Clash IR drift");
    }

    fn hiddify_extension_clash_input() -> Value {
        json!({
            "proxies": [
                {
                    "name": "vless-xhttp-plain-dl",
                    "type": "vless",
                    "server": "up.example.com",
                    "port": 443,
                    "uuid": "33333333-3333-3333-3333-333333333333",
                    "encryption": "mlkem768x25519plus.native.0rtt.key",
                    "tls": true,
                    "sni": "up.example.com",
                    "network": "xhttp",
                    "xhttp-opts": {
                        "mode": "packet-up",
                        "path": "/xhttp",
                        "headers": { "Host": "up.example.com", "X-Up": "1" },
                        "x-padding-bytes": "100-500",
                        "reuse-settings": { "max-concurrency": "8-16" },
                        "download-settings": {
                            "server": "down.example.com",
                            "port": 80,
                            "path": "/dl",
                            "tls": false
                        }
                    }
                },
                {
                    "name": "vmess-kcp",
                    "type": "vmess",
                    "server": "kcp.example.com",
                    "port": 10000,
                    "uuid": "44444444-4444-4444-4444-444444444444",
                    "alterId": 0,
                    "cipher": "auto",
                    "network": "kcp",
                    "mkcp-opts": {
                        "mtu": 1350, "tti": 20, "uplink-capacity": 10, "downlink-capacity": 50,
                        "seed": "seed-123", "header": "srtp"
                    }
                },
                {
                    "name": "awg-node",
                    "type": "wireguard",
                    "private-key": "privkey",
                    "ip": "10.0.0.2/32",
                    "server": "198.51.100.2",
                    "port": 51820,
                    "public-key": "pubkey",
                    "amnezia-wg-option": {
                        "jc": 4, "jmin": 40, "jmax": 70, "h1": "100-200", "random-trailers": true
                    }
                },
                {
                    "name": "mieru-node", "type": "mieru", "server": "mieru.example.com",
                    "port-range": "2000-2010", "transport": "tcp", "username": "u", "password": "p"
                },
                {
                    "name": "sudoku-node", "type": "sudoku", "server": "sdk.example.com",
                    "port": 443, "key": "sdk-key", "aead-method": "chacha20-poly1305"
                },
                {
                    "name": "sq-node", "type": "shadowquic", "server": "sq.example.com",
                    "port": 443, "username": "u", "password": "p",
                    "sni": "sq.example.com", "alpn": ["h3"]
                },
                {
                    "name": "tt-node", "type": "trusttunnel", "server": "tt.example.com",
                    "port": 443, "username": "u", "password": "p",
                    "sni": "tt.example.com", "quic": true
                },
                {
                    "name": "masque-node", "type": "masque", "server": "2001:db8::1",
                    "port": 443, "private-key": "mpriv", "public-key": "mpub",
                    "ip": "172.16.0.2/32", "sni": "engage.cloudflareclient.com", "network": "h2"
                }
            ]
        })
    }

    #[test]
    fn chains_clash_to_hiddify_to_clash_preserving_extensions() {
        let clash = hiddify_extension_clash_input();
        let opts = EmitOptions::default();
        let initial = parse_input(&clash.to_string(), "ext.json", Some(Format::Clash)).unwrap();
        assert!(
            initial.warnings.is_empty(),
            "unexpected initial warnings: {:?}",
            initial.warnings
        );

        let after_hiddify = round_trip_hop(&initial.document, Format::Hiddify, &opts);
        // Hiddify materializes omitted download host/headers/xmux from the outer xhttp object
        // and emits WireGuard/AmneziaWG under endpoints after outbounds.
        let mut expected_after_hiddify = initial.document;
        if let IrProtocol::Vless(vless) = &mut expected_after_hiddify.nodes[0].protocol
            && let Some(Transport::Xhttp(xhttp)) = &mut vless.transport
            && let Some(dl) = &mut xhttp.download_settings
        {
            dl.host.clone_from(&xhttp.host);
            dl.headers.clone_from(&xhttp.headers);
            dl.reuse_settings.clone_from(&xhttp.reuse_settings);
        }
        let awg_pos = expected_after_hiddify
            .nodes
            .iter()
            .position(|node| node.tag == "awg-node")
            .unwrap();
        let awg_node = expected_after_hiddify.nodes.remove(awg_pos);
        expected_after_hiddify.nodes.push(awg_node);
        assert_eq!(
            after_hiddify, expected_after_hiddify,
            "Clash -> Hiddify IR drift"
        );
        let after_clash = round_trip_hop(&after_hiddify, Format::Clash, &opts);
        assert_eq!(
            after_clash, expected_after_hiddify,
            "Hiddify -> Clash IR drift"
        );
    }

    fn xhttp_download_tls(doc: &IrDocument) -> Option<&TlsOptions> {
        let IrProtocol::Vless(vless) = &doc.nodes[0].protocol else {
            panic!("expected vless");
        };
        let Some(Transport::Xhttp(xhttp)) = &vless.transport else {
            panic!("expected xhttp");
        };
        xhttp.download_settings.as_ref().unwrap().tls.as_ref()
    }

    #[test]
    fn preserves_plaintext_download_from_hiddify_to_xray_and_clash() {
        let hiddify = json!({
            "outbounds": [{
                "type": "vless",
                "tag": "xh-plain-dl",
                "server": "up.example.com",
                "server_port": 443,
                "uuid": "55555555-5555-5555-5555-555555555555",
                "tls": { "enabled": true, "server_name": "up.example.com" },
                "transport": {
                    "type": "xhttp",
                    "mode": "packet-up",
                    "path": "/up",
                    "download": {
                        "server": "plain.example.com",
                        "server_port": 80,
                        "path": "/dl",
                        "tls": { "enabled": false }
                    }
                }
            }]
        });

        let hiddify_ir =
            parse_input(&hiddify.to_string(), "hiddify.json", Some(Format::Hiddify)).unwrap();
        assert!(
            hiddify_ir.warnings.is_empty(),
            "warnings: {:?}",
            hiddify_ir.warnings
        );
        assert!(
            xhttp_download_tls(&hiddify_ir.document).is_some_and(|tls| !tls.enabled),
            "expected explicit disabled download TLS from Hiddify"
        );

        let xray_out =
            emit_document(&hiddify_ir.document, Format::Xray, &EmitOptions::default()).unwrap();
        assert!(
            xray_out.warnings.is_empty(),
            "warnings: {:?}",
            xray_out.warnings
        );
        let xray_val: Value = serde_json::from_str(&xray_out.content).unwrap();
        let dl_json = &xray_val["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"];
        assert!(dl_json.get("security").is_none(), "dl_json={dl_json}");

        let xray_reparsed =
            parse_input(&xray_out.content, "xray.json", Some(Format::Xray)).unwrap();
        assert!(xhttp_download_tls(&xray_reparsed.document).is_none());

        let clash_opts = EmitOptions {
            clash_json: true,
            ..EmitOptions::default()
        };
        for (label, doc) in [
            ("Some(disabled)", &hiddify_ir.document),
            ("None", &xray_reparsed.document),
        ] {
            let clash_json = emit_document(doc, Format::Clash, &clash_opts).unwrap();
            assert!(
                clash_json.warnings.is_empty(),
                "warnings ({label}): {:?}",
                clash_json.warnings
            );
            let clash_val: Value = serde_json::from_str(&clash_json.content).unwrap();
            assert_eq!(
                clash_val["proxies"][0]["xhttp-opts"]["download-settings"]["tls"],
                json!(false),
                "Clash must emit tls: false when download.tls is {label} under outer TLS"
            );
            let clash_reparsed =
                parse_input(&clash_json.content, "clash.json", Some(Format::Clash)).unwrap();
            assert!(
                xhttp_download_tls(&clash_reparsed.document).is_none(),
                "re-parsed Clash download TLS ({label}) must stay plaintext"
            );
        }
    }

    #[test]
    fn chains_v2fly_to_singbox_to_v2fly_preserving_ir() {
        let v2fly = json!({
            "outbounds": [
                {
                    "tag": "vmess-ws",
                    "protocol": "vmess",
                    "settings": {
                        "address": "vm.example.com",
                        "port": 443,
                        "uuid": "66666666-6666-6666-6666-666666666666"
                    },
                    "streamSettings": {
                        "transport": "ws",
                        "transportSettings": {
                            "path": "/ws",
                            "header": [{ "key": "Host", "value": "ws.example.com" }],
                            "maxEarlyData": 2048,
                            "earlyDataHeaderName": "Sec-WebSocket-Protocol"
                        },
                        "security": "utls",
                        "securitySettings": {
                            "imitate": "chrome_auto",
                            "tlsConfig": {
                                "serverName": "vm.example.com",
                                "nextProtocol": ["http/1.1"]
                            }
                        }
                    }
                },
                {
                    "tag": "vless-hu",
                    "protocol": "vless",
                    "settings": {
                        "address": "vl.example.com",
                        "port": 443,
                        "uuid": "77777777-7777-7777-7777-777777777777"
                    },
                    "streamSettings": {
                        "transport": "httpupgrade",
                        "transportSettings": {
                            "path": "/hu",
                            "header": [{ "key": "Host", "value": "hu.example.com" }]
                        },
                        "security": "tls",
                        "securitySettings": {
                            "serverName": "vl.example.com",
                            "nextProtocol": ["http/1.1"]
                        }
                    }
                },
                {
                    "tag": "ss-aes",
                    "protocol": "shadowsocks",
                    "settings": {
                        "address": "ss.example.com",
                        "port": 8388,
                        "method": "AES_256_GCM",
                        "password": "pw"
                    }
                },
                {
                    "tag": "hy2-v5",
                    "protocol": "hysteria2",
                    "settings": {
                        "server": [{ "address": "hy2.example.com", "port": 443 }]
                    },
                    "streamSettings": {
                        "transport": "hysteria2",
                        "transportSettings": { "password": "hpw" },
                        "security": "tls",
                        "securitySettings": {
                            "serverName": "hy2.example.com",
                            "nextProtocol": ["h3"]
                        }
                    }
                },
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "block", "protocol": "blackhole" }
            ]
        });

        let opts = EmitOptions::default();
        let initial = parse_input(&v2fly.to_string(), "v2fly.json", Some(Format::V2Fly)).unwrap();
        assert!(
            initial.warnings.is_empty(),
            "warnings: {:?}",
            initial.warnings
        );

        let after_sb = round_trip_hop(&initial.document, Format::SingBox, &opts);
        let after_v2fly = round_trip_hop(&after_sb, Format::V2Fly, &opts);
        assert_eq!(after_sb, initial.document, "V2Fly -> SingBox IR drift");
        assert_eq!(after_v2fly, initial.document, "SingBox -> V2Fly IR drift");
    }

    #[test]
    fn unfolds_and_folds_shadowtls_across_uri_clash_and_singbox() {
        let uri = "ss://YWVzLTI1Ni1nY206c3MtcGFzcw==@stls.example.com:443/?plugin=shadow-tls%3Bhost%3Dwww.example.com%3Bpassword%3Dstls-pass%3Bversion%3D3#ss-chain\n";
        let opts = EmitOptions::default();

        let from_uri = parse_input(uri, "sub.uri", Some(Format::Uri)).unwrap();
        assert!(
            from_uri.warnings.is_empty(),
            "warnings: {:?}",
            from_uri.warnings
        );
        assert_eq!(from_uri.document.nodes.len(), 2);
        assert!(from_uri.document.nodes[1].auxiliary);
        assert_eq!(
            from_uri.document.nodes[0].dial.detour.as_deref(),
            Some("ss-chain-shadowtls")
        );

        let clash_out = emit_document(&from_uri.document, Format::Clash, &opts).unwrap();
        assert!(
            clash_out.warnings.is_empty(),
            "warnings: {:?}",
            clash_out.warnings
        );
        assert_eq!(
            clash_out.content.matches("type: ss").count(),
            1,
            "Clash must fold ShadowTLS inline:\n{}",
            clash_out.content
        );
        assert!(clash_out.content.contains("plugin: shadow-tls"));

        let from_clash =
            parse_input(&clash_out.content, "clash.yaml", Some(Format::Clash)).unwrap();
        assert!(
            from_clash.warnings.is_empty(),
            "warnings: {:?}",
            from_clash.warnings
        );
        assert_eq!(from_clash.document, from_uri.document);

        let sb_out = emit_document(&from_clash.document, Format::SingBox, &opts).unwrap();
        assert!(
            sb_out.warnings.is_empty(),
            "warnings: {:?}",
            sb_out.warnings
        );
        let sb_json: Value = serde_json::from_str(&sb_out.content).unwrap();
        assert_eq!(sb_json["outbounds"].as_array().unwrap().len(), 2);

        let from_sb = parse_input(&sb_out.content, "sb.json", Some(Format::SingBox)).unwrap();
        assert!(
            from_sb.warnings.is_empty(),
            "warnings: {:?}",
            from_sb.warnings
        );
        assert_eq!(from_sb.document, from_uri.document);
        assert!(from_sb.document.nodes[1].auxiliary);
    }

    #[test]
    fn singbox_to_clash_yaml_and_json_round_trip_identically() {
        let singbox = json!({
            "outbounds": [
                { "type": "selector", "tag": "skip-group", "outbounds": ["direct"] },
                { "type": "direct", "tag": "direct" },
                { "type": "block", "tag": "block" },
                {
                    "type": "shadowsocks",
                    "tag": "ss-1",
                    "server": "1.2.3.4",
                    "server_port": 8388,
                    "method": "aes-256-gcm",
                    "password": "pw"
                },
                {
                    "type": "trojan",
                    "tag": "tr-1",
                    "server": "tr.example.com",
                    "server_port": 443,
                    "password": "tpw",
                    "tls": { "enabled": true, "server_name": "tr.example.com" }
                },
                {
                    "type": "anytls",
                    "tag": "any-1",
                    "server": "any.example.com",
                    "server_port": 443,
                    "password": "apw",
                    "idle_session_check_interval": "30s",
                    "idle_session_timeout": "60s",
                    "min_idle_session": 2,
                    "tls": { "enabled": true, "server_name": "any.example.com" }
                }
            ],
            "endpoints": [
                {
                    "type": "wireguard",
                    "tag": "wg-1",
                    "address": ["10.0.0.2/32"],
                    "private_key": "wg-priv",
                    "mtu": 1280,
                    "peers": [{
                        "address": "198.51.100.3",
                        "port": 51820,
                        "public_key": "wg-pub",
                        "allowed_ips": ["0.0.0.0/0"]
                    }]
                }
            ]
        });

        let sb_ir = parse_input(&singbox.to_string(), "sb.json", Some(Format::SingBox)).unwrap();
        assert!(sb_ir.warnings.is_empty(), "warnings: {:?}", sb_ir.warnings);

        let yaml_out =
            emit_document(&sb_ir.document, Format::Clash, &EmitOptions::default()).unwrap();
        assert!(
            yaml_out.warnings.is_empty(),
            "warnings: {:?}",
            yaml_out.warnings
        );
        assert!(!yaml_out.content.contains("proxy-groups"));

        let json_out = emit_document(
            &sb_ir.document,
            Format::Clash,
            &EmitOptions {
                clash_json: true,
                ..EmitOptions::default()
            },
        )
        .unwrap();
        assert!(
            json_out.warnings.is_empty(),
            "warnings: {:?}",
            json_out.warnings
        );
        let json_val: Value = serde_json::from_str(&json_out.content).unwrap();
        assert_eq!(json_val.as_object().unwrap().len(), 1);
        assert!(json_val.get("proxies").is_some());

        let from_yaml = parse_input(&yaml_out.content, "c.yaml", Some(Format::Clash)).unwrap();
        let from_json = parse_input(&json_out.content, "c.json", Some(Format::Clash)).unwrap();
        assert_eq!(from_yaml.document, sb_ir.document);
        assert_eq!(from_json.document, sb_ir.document);
    }

    fn make_ss_detour(tag: &str, detour: &str) -> IrNode {
        let mut node = IrNode::new(
            tag,
            IrProtocol::Shadowsocks(ShadowsocksProxy {
                server: Some("198.51.100.1".to_owned()),
                port: Some(8388),
                cipher: "aes-256-gcm".to_owned(),
                password: "secret".to_owned(),
                plugin: None,
                udp_over_tcp: None,
                multiplex: None,
            }),
        );
        node.dial.detour = Some(detour.to_owned());
        node
    }

    fn make_vless_node(
        tag: &str,
        encryption: Option<&str>,
        transport: Option<Transport>,
        reality: Option<RealityOptions>,
    ) -> IrNode {
        IrNode::new(
            tag,
            IrProtocol::Vless(Box::new(VlessProxy {
                server: "v.example.com".to_owned(),
                port: 443,
                uuid: "11111111-1111-1111-1111-111111111111".to_owned(),
                flow: None,
                encryption: encryption.map(str::to_owned),
                packet_encoding: None,
                client_version: None,
                transport,
                tls: Some(TlsOptions {
                    enabled: true,
                    server_name: Some("www.example.com".to_owned()),
                    reality,
                    ..TlsOptions::default()
                }),
                multiplex: None,
            })),
        )
    }

    fn incapable_format_nodes() -> Vec<IrNode> {
        let xhttp = Transport::Xhttp(Box::new(XhttpTransport {
            mode: Some(XhttpMode::Auto),
            path: Some("/x".to_owned()),
            download_settings: Some(XhttpDownloadSettings {
                server: Some("dl.example.com".to_owned()),
                port: Some(80),
                tls: Some(TlsOptions {
                    enabled: false,
                    ..TlsOptions::default()
                }),
                ..XhttpDownloadSettings::default()
            }),
            ..XhttpTransport::default()
        }));
        let awg = IrNode::new(
            "wg-awg",
            IrProtocol::WireGuard(Box::new(WireGuardProxy {
                address_cidr: vec!["10.0.0.2/32".to_owned()],
                private_key: "priv".to_owned(),
                mtu: None,
                peers: vec![WireGuardPeer {
                    server: Some("198.51.100.9".to_owned()),
                    port: Some(51820),
                    public_key: "pub".to_owned(),
                    preshared_key: None,
                    allowed_ips: vec!["0.0.0.0/0".to_owned()],
                    persistent_keepalive_interval: None,
                    reserved: None,
                }],
                awg: Some(AmneziaWgOptions {
                    jc: Some(4),
                    ..AmneziaWgOptions::default()
                }),
            })),
        );
        let shared_stls = IrNode::new(
            "shared-stls",
            IrProtocol::ShadowTls(ShadowTlsProxy {
                server: "s.example.com".to_owned(),
                port: 443,
                version: 3,
                password: Some("spw".to_owned()),
                tls: TlsOptions {
                    enabled: true,
                    ..TlsOptions::default()
                },
            }),
        );
        vec![
            make_ss_detour("ss-detour", "front-relay"),
            make_vless_node(
                "vl-reality",
                None,
                None,
                Some(RealityOptions {
                    public_key: "pub".to_owned(),
                    short_id: Some("01".to_owned()),
                    spider_x: None,
                }),
            ),
            make_vless_node(
                "vl-enc",
                Some("mlkem768x25519plus.native.0rtt.key"),
                None,
                None,
            ),
            make_vless_node("vl-xhttp", None, Some(xhttp), None),
            awg,
            shared_stls,
            make_ss_detour("ss-shared-a", "shared-stls"),
            make_ss_detour("ss-shared-b", "shared-stls"),
        ]
    }

    fn assert_all_skipped(
        nodes: &[IrNode],
        target: Format,
        options: &EmitOptions,
        array_key: &str,
    ) {
        let count = nodes.len();
        let emitted = emit_document(
            &IrDocument {
                nodes: nodes.to_vec(),
            },
            target,
            options,
        )
        .unwrap();
        if target == Format::Uri {
            assert_eq!(emitted.content, "");
        } else {
            let val: Value = serde_json::from_str(&emitted.content).unwrap();
            assert_eq!(val[array_key].as_array().unwrap().len(), 0);
            assert!(val.get("endpoints").is_none());
        }
        assert_eq!(
            emitted.warnings.len(),
            count,
            "target={target} warnings={:?}",
            emitted.warnings
        );
    }

    #[test]
    fn refuses_silent_downgrade_or_leak_to_incapable_formats() {
        let nodes = incapable_format_nodes();
        let opts = EmitOptions::default();
        let clash_opts = EmitOptions {
            clash_json: true,
            ..opts.clone()
        };

        assert_all_skipped(
            &[nodes[0].clone(), nodes[4].clone()],
            Format::Uri,
            &opts,
            "",
        );
        assert_all_skipped(
            &[nodes[2].clone(), nodes[3].clone(), nodes[4].clone()],
            Format::SingBox,
            &opts,
            "outbounds",
        );
        assert_all_skipped(
            &[
                nodes[1].clone(),
                nodes[2].clone(),
                nodes[3].clone(),
                nodes[4].clone(),
            ],
            Format::V2Fly,
            &opts,
            "outbounds",
        );
        assert_all_skipped(&[nodes[4].clone()], Format::Xray, &opts, "outbounds");
        assert_all_skipped(
            &[nodes[5].clone(), nodes[6].clone(), nodes[7].clone()],
            Format::Clash,
            &clash_opts,
            "proxies",
        );
    }

    #[test]
    fn duplicate_shadowtls_tags_do_not_misbind_detour_in_chains() {
        let make_stls = |tag: &str, server: &str| {
            IrNode::new(
                tag,
                IrProtocol::ShadowTls(ShadowTlsProxy {
                    server: server.to_owned(),
                    port: 443,
                    version: 3,
                    password: Some("spw".to_owned()),
                    tls: TlsOptions {
                        enabled: true,
                        ..TlsOptions::default()
                    },
                }),
            )
        };
        let mut ss = IrNode::new(
            "ss-dup-target",
            IrProtocol::Shadowsocks(ShadowsocksProxy {
                server: None,
                port: None,
                cipher: "aes-256-gcm".to_owned(),
                password: "pw".to_owned(),
                plugin: None,
                udp_over_tcp: None,
                multiplex: None,
            }),
        );
        ss.dial.detour = Some("dup-stls".to_owned());

        let doc = IrDocument {
            nodes: vec![
                make_stls("dup-stls", "first.example.com"),
                make_stls("dup-stls", "second.example.com"),
                ss,
            ],
        };
        let clash_out = emit_document(
            &doc,
            Format::Clash,
            &EmitOptions {
                clash_json: true,
                ..EmitOptions::default()
            },
        )
        .unwrap();
        let clash_json: Value = serde_json::from_str(&clash_out.content).unwrap();
        assert_eq!(
            clash_json["proxies"].as_array().unwrap().len(),
            0,
            "duplicate ShadowTLS tag must never fold ambiguously: {}",
            clash_out.content
        );
        assert_eq!(
            clash_out.warnings.len(),
            3,
            "warnings={:?}",
            clash_out.warnings
        );
    }

    #[test]
    fn chains_naive_across_singbox_clash_and_uri_preserving_ir() {
        let singbox = json!({
            "outbounds": [{
                "type": "naive",
                "tag": "naive-chain",
                "server": "naive.example.com",
                "server_port": 443,
                "username": "alice",
                "password": "secret:value",
                "insecure_concurrency": 2,
                "extra_headers": {
                    "X-One": "1",
                    "X-Two": "two"
                },
                "udp_over_tcp": { "enabled": true, "version": 2 },
                "quic": true,
                "quic_congestion_control": "bbr2",
                "tls": {
                    "enabled": true,
                    "server_name": "sni.example.com",
                    "ech": {
                        "enabled": true,
                        "config": [
                            "-----BEGIN ECH CONFIGS-----",
                            "AEX+DQ==",
                            "-----END ECH CONFIGS-----"
                        ]
                    }
                }
            }]
        });
        let opts = EmitOptions::default();
        let initial = parse_input(&singbox.to_string(), "sb.json", Some(Format::SingBox)).unwrap();
        assert!(
            initial.warnings.is_empty(),
            "warnings={:?}",
            initial.warnings
        );

        let after_clash = round_trip_hop(&initial.document, Format::Clash, &opts);
        let after_uri = round_trip_hop(&after_clash, Format::Uri, &opts);
        let after_sb = round_trip_hop(&after_uri, Format::SingBox, &opts);

        assert_eq!(after_clash, initial.document, "SingBox -> Clash IR drift");
        assert_eq!(after_uri, initial.document, "Clash -> Uri IR drift");
        assert_eq!(after_sb, initial.document, "Uri -> SingBox IR drift");
    }
}
