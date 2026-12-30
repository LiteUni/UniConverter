//! Integration tests for the plain and Base64 proxy share URI codec.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;
    use std::time::Duration;

    use serde_json::{Value, json};
    use uniconverter_core::ir::{
        AmneziaWgOptions, AnyTlsProxy, EchOptions, GrpcTransport, HttpProxy, Hysteria2Proxy,
        HysteriaProxy, MasqueProxy, MieruProxy, NaiveNetwork, NaiveProxy, OpenVpnProxy, PortRange,
        RangeOrInt, RealityOptions, ShadowQuicProxy, ShadowTlsProxy, ShadowsocksProxy,
        Sip003Plugin, SnellProxy, Socks5Proxy, SshProxy, SudokuProxy, TailscaleProxy, TlsOptions,
        Transport, TrojanProxy, TrustTunnelProxy, TuicProxy, VlessProxy, VmessProxy, WireGuardPeer,
        WireGuardProxy, WsTransport, XhttpMode, XhttpReuseSettings, XhttpTransport,
        parse_sha256_hex,
    };
    use uniconverter_core::wire::base64_text::{self, MAX_BASE64_OUTPUT_BYTES};
    use uniconverter_core::{
        EmitOptions, Format, IrDocument, IrNode, IrProtocol, TranspileError, emit_document,
        parse_input, transpile,
    };

    const SAMPLE_PIN_HEX: &str = "7ea15b96ce1e4d4c76cbf48ee86ea7cca09653be4e982c054c56da347b0b9738";
    const SAMPLE_PIN_COLONS: &str = "7E:A1:5B:96:CE:1E:4D:4C:76:CB:F4:8E:E8:6E:A7:CC:A0:96:53:BE:4E:98:2C:05:4C:56:DA:34:7B:0B:97:38";

    fn round_trip_uri(raw: &str) -> (IrDocument, String, IrDocument) {
        let parsed = parse_input(raw, "test.uri", Some(Format::Uri)).unwrap();
        assert_eq!(parsed.warnings, Vec::<String>::new(), "parse {raw}");
        let emitted =
            emit_document(&parsed.document, Format::Uri, &EmitOptions::default()).unwrap();
        assert_eq!(emitted.warnings, Vec::<String>::new(), "emit {raw}");
        let reparsed = parse_input(&emitted.content, "roundtrip.uri", Some(Format::Uri)).unwrap();
        assert_eq!(
            reparsed.warnings,
            Vec::<String>::new(),
            "reparse {}",
            emitted.content
        );
        (parsed.document, emitted.content, reparsed.document)
    }

    fn percent_encode_query_value(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        for byte in raw.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                out.push(char::from(byte));
            } else {
                let _ = write!(out, "%{byte:02X}");
            }
        }
        out
    }

    fn make_shadowtls(tag: &str, server: &str, port: u16, insecure: bool) -> IrNode {
        IrNode::new(
            tag,
            IrProtocol::ShadowTls(ShadowTlsProxy {
                server: server.to_owned(),
                port,
                version: 3,
                password: Some("spw".to_owned()),
                tls: TlsOptions {
                    enabled: true,
                    server_name: Some("sni.example".to_owned()),
                    insecure,
                    ..TlsOptions::default()
                },
            }),
        )
    }

    #[test]
    fn parses_plain_multiline_and_base64_subscription_and_emits_base64() {
        let plain = "\n#profile-title: My Sub\n\nvless://11111111-1111-1111-1111-111111111111@v.example:443?security=tls&sni=v.example#Node%20One\n\n# another comment\ntrojan://secret-pw@t.example:443?sni=t.example#Node-Two\n";
        let parsed = parse_input(plain, "sub.txt", None).unwrap();
        assert_eq!(parsed.warnings, Vec::<String>::new());
        assert_eq!(parsed.document.nodes.len(), 2);
        assert_eq!(parsed.document.nodes[0].tag, "Node One");
        assert_eq!(parsed.document.nodes[1].tag, "Node-Two");

        let b64_emitted = emit_document(
            &parsed.document,
            Format::Uri,
            &EmitOptions {
                uri_base64: true,
                ..EmitOptions::default()
            },
        )
        .unwrap();
        assert_eq!(b64_emitted.warnings, Vec::<String>::new());
        assert!(!b64_emitted.content.contains("://"));

        let decoded =
            base64_text::decode_utf8(&b64_emitted.content, MAX_BASE64_OUTPUT_BYTES).unwrap();
        assert!(decoded.ends_with('\n'));
        assert_eq!(decoded.lines().count(), 2);

        let reparsed = parse_input(&b64_emitted.content, "sub.b64", None).unwrap();
        assert_eq!(reparsed.warnings, Vec::<String>::new());
        assert_eq!(reparsed.document, parsed.document);
    }

    #[test]
    fn comments_only_and_empty_explicit_uri_return_empty_document() {
        for input in ["", "   \n\t ", "#profile-title: Empty\n# note\n"] {
            let parsed = parse_input(input, "empty.uri", Some(Format::Uri)).unwrap();
            assert_eq!(parsed.document.nodes, Vec::<IrNode>::new());
            assert_eq!(parsed.warnings, Vec::<String>::new());
        }
    }

    #[test]
    fn vless_round_trips_reality_ws_grpc_and_shadowtls() {
        let reality = format!(
            "vless://uuid-1@example.com:443?encryption=none&flow=xtls-rprx-vision&packetEncoding=xudp&security=reality&sni=www.example&fp=chrome&alpn=h2,http/1.1&pbk=pubKey123&sid=abcd&spx=%2Fpath&pinSHA256={SAMPLE_PIN_COLONS}&ech=AEX%2BDQ%3D%3D&type=tcp#vl-reality"
        );
        let (doc, emitted, reparsed) = round_trip_uri(&reality);
        assert!(emitted.contains("security=reality"));
        assert_eq!(doc, reparsed);
        let IrProtocol::Vless(vless) = &doc.nodes[0].protocol else {
            panic!("expected vless");
        };
        let tls = vless.tls.as_ref().unwrap();
        assert_eq!(
            tls.pinned_cert_sha256,
            vec![parse_sha256_hex(SAMPLE_PIN_HEX).unwrap()]
        );
        assert_eq!(
            tls.reality,
            Some(RealityOptions {
                public_key: "pubKey123".to_owned(),
                short_id: Some("abcd".to_owned()),
                spider_x: Some("/path".to_owned()),
            })
        );
        assert_eq!(
            tls.ech,
            Some(EchOptions {
                config_base64: Some("AEX+DQ==".to_owned()),
                query_server_name: None,
            })
        );

        let ws = "vless://uuid-2@ws.example:8443?security=tls&sni=ws.example&insecure=1&type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example#vl-ws";
        let (doc_ws, _, reparsed_ws) = round_trip_uri(ws);
        assert_eq!(doc_ws, reparsed_ws);
        let IrProtocol::Vless(vl_ws) = &doc_ws.nodes[0].protocol else {
            panic!("expected vless");
        };
        assert_eq!(
            vl_ws.transport,
            Some(Transport::Ws(WsTransport {
                path: Some("/ws?ed=2048".to_owned()),
                headers: BTreeMap::from([("Host".to_owned(), "cdn.example".to_owned())]),
                max_early_data: None,
                early_data_header_name: None,
            }))
        );

        let grpc = "vless://uuid-3@[::1]:443?security=tls&type=grpc&serviceName=svc.grpc&authority=auth.example&mode=multi#vl-grpc";
        let (doc_grpc, emitted_grpc, reparsed_grpc) = round_trip_uri(grpc);
        assert!(emitted_grpc.contains("[::1]:443"));
        assert_eq!(doc_grpc, reparsed_grpc);
        let IrProtocol::Vless(vl_grpc) = &doc_grpc.nodes[0].protocol else {
            panic!("expected vless");
        };
        assert_eq!(
            vl_grpc.transport,
            Some(Transport::Grpc(GrpcTransport {
                service_name: Some("svc.grpc".to_owned()),
                authority: Some("auth.example".to_owned()),
                multi_mode: Some(true),
            }))
        );

        let stls = "vless://uuid-5@stls.example:443?security=tls&sni=inner.example&shadow-tls-password=spw&shadow-tls-version=3&shadow-tls-sni=outer.example#vl-stls";
        let (doc_stls, emitted_stls, reparsed_stls) = round_trip_uri(stls);
        assert_eq!(doc_stls.nodes.len(), 2);
        assert_eq!(
            doc_stls.nodes[0].dial.detour.as_deref(),
            Some("vl-stls-shadowtls")
        );
        assert!(doc_stls.nodes[1].auxiliary);
        assert!(emitted_stls.contains("shadow-tls-password=spw"));
        assert_eq!(doc_stls, reparsed_stls);
    }

    #[test]
    fn vless_round_trips_xhttp_h2_httpupgrade_raw_http_and_mkcp() {
        let extra = json!({
            "headers": { "X-Test": "1" },
            "noGRPCHeader": true,
            "xPaddingBytes": "100-500",
            "xmux": { "maxConcurrency": 8, "hKeepAlivePeriod": 30 }
        })
        .to_string();
        let xhttp = format!(
            "vless://uuid-4@xh.example:443?security=tls&type=xhttp&path=%2Fxh&host=xh.example&mode=packet-up&extra={}#vl-xhttp",
            percent_encode_query_value(&extra)
        );
        let (doc_xh, _, reparsed_xh) = round_trip_uri(&xhttp);
        assert_eq!(doc_xh, reparsed_xh);
        let IrProtocol::Vless(vl_xh) = &doc_xh.nodes[0].protocol else {
            panic!("expected vless");
        };
        assert_eq!(
            vl_xh.transport,
            Some(Transport::Xhttp(Box::new(XhttpTransport {
                mode: Some(XhttpMode::PacketUp),
                path: Some("/xh".to_owned()),
                host: Some("xh.example".to_owned()),
                headers: BTreeMap::from([("X-Test".to_owned(), "1".to_owned())]),
                no_grpc_header: Some(true),
                x_padding_bytes: Some(RangeOrInt::Range("100-500".to_owned())),
                reuse_settings: Some(XhttpReuseSettings {
                    max_concurrency: Some(RangeOrInt::Int(8)),
                    h_keep_alive_period: Some(30),
                    ..XhttpReuseSettings::default()
                }),
                ..XhttpTransport::default()
            })))
        );

        for raw in [
            "vless://u@h.example:443?security=tls&type=http&path=%2Fh2&host=a.example,b.example#vl-h2",
            "vless://u@h.example:443?security=tls&type=httpupgrade&path=%2Fup&host=up.example#vl-up",
            "vless://u@h.example:80?security=none&type=tcp&headerType=http&path=%2Fp1,%2Fp2&host=h1.example#vl-raw",
            "vless://u@k.example:443?security=none&type=kcp&headerType=srtp&seed=myseed#vl-kcp",
        ] {
            let (doc, emitted, reparsed) = round_trip_uri(raw);
            assert_eq!(doc, reparsed, "mismatch for {raw}\n{emitted}");
        }
    }

    #[test]
    fn vmess_round_trips_base64_json_and_parses_query_style() {
        let vmess_json = json!({
            "v": "2",
            "ps": "vm-ws",
            "add": "vm.example",
            "port": 443,
            "id": "22222222-2222-2222-2222-222222222222",
            "aid": 0,
            "scy": "aes-128-gcm",
            "net": "ws",
            "type": "none",
            "host": "cdn.vm.example",
            "path": "/ray",
            "tls": "tls",
            "sni": "sni.vm.example",
            "alpn": "h2,http/1.1",
            "fp": "firefox",
            "insecure": "1",
            "pinSHA256": SAMPLE_PIN_HEX,
            "ech": "AEX+DQ=="
        });
        let uri = format!(
            "vmess://{}",
            base64_text::encode_standard(vmess_json.to_string().as_bytes())
        );
        let (doc, emitted, reparsed) = round_trip_uri(&uri);
        assert!(emitted.starts_with("vmess://"));
        assert_eq!(doc, reparsed);

        let decoded =
            base64_text::decode_utf8(emitted.trim().strip_prefix("vmess://").unwrap(), 8192)
                .unwrap();
        let out_json: Value = serde_json::from_str(&decoded).unwrap();
        assert_eq!(out_json["v"], "2");
        assert_eq!(out_json["ps"], "vm-ws");
        assert_eq!(out_json["port"], "443");
        assert_eq!(out_json["aid"], "0");

        let query_uri = "vmess://33333333-3333-3333-3333-333333333333@q.example:8443?aid=2&security=tls&sni=q.example&scy=chacha20-poly1305&type=grpc&serviceName=vm.svc&mode=multi#vm-query";
        let (qdoc, _, qreparsed) = round_trip_uri(query_uri);
        assert_eq!(qdoc, qreparsed);
        let IrProtocol::Vmess(vm) = &qdoc.nodes[0].protocol else {
            panic!("expected vmess");
        };
        assert_eq!(vm.alter_id, 2);
        assert_eq!(vm.cipher, "chacha20-poly1305");

        let reordered = "vmess://33333333-3333-3333-3333-333333333333@q.example:8443?scy=chacha20-poly1305&security=tls&sni=q.example#vm-query";
        let (rdoc, _, rreparsed) = round_trip_uri(reordered);
        assert_eq!(rdoc, rreparsed);
        let IrProtocol::Vmess(rvm) = &rdoc.nodes[0].protocol else {
            panic!("expected vmess");
        };
        assert_eq!(rvm.cipher, "chacha20-poly1305");
        assert!(rvm.tls.as_ref().is_some_and(|t| t.enabled));

        let cipher_in_security = "vmess://33333333-3333-3333-3333-333333333333@q.example:8443?security=aes-128-gcm&type=ws#vm-cipher";
        let (cdoc, _, creparsed) = round_trip_uri(cipher_in_security);
        assert_eq!(cdoc, creparsed);
        let IrProtocol::Vmess(cvm) = &cdoc.nodes[0].protocol else {
            panic!("expected vmess");
        };
        assert_eq!(cvm.cipher, "aes-128-gcm");
        assert!(cvm.tls.is_none());
    }

    #[test]
    fn shadowsocks_parses_sip002_2022_legacy_obfs_and_shadowtls() {
        let sip002_creds = base64_text::encode_url_safe_no_pad(b"aes-128-gcm:pass123");
        let sip002 = format!(
            "ss://{sip002_creds}@ss.example:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example#ss-obfs"
        );
        let (doc, emitted, reparsed) = round_trip_uri(&sip002);
        assert!(emitted.starts_with("ss://"));
        assert!(emitted.contains("plugin=obfs-local"));
        assert_eq!(doc, reparsed);
        let IrProtocol::Shadowsocks(ss) = &doc.nodes[0].protocol else {
            panic!("expected shadowsocks");
        };
        assert_eq!(
            ss.plugin,
            Some(Sip003Plugin {
                name: "obfs-local".to_owned(),
                mode: Some("http".to_owned()),
                host: Some("cdn.example".to_owned()),
                path: None,
                tls: None,
                mux: None,
                extra: BTreeMap::new(),
            })
        );

        let ss2022 = "ss://2022-blake3-aes-128-gcm:aB1/cD2+eF3=gH4=@ss22.example:8443#ss-2022";
        let (doc22, emitted22, reparsed22) = round_trip_uri(ss2022);
        assert!(
            emitted22.starts_with("ss://2022-blake3-aes-128-gcm:"),
            "AEAD-2022 must emit plaintext percent-encoded SIP002 userinfo: {emitted22}"
        );
        assert_eq!(doc22, reparsed22);
        let IrProtocol::Shadowsocks(s22) = &doc22.nodes[0].protocol else {
            panic!("expected shadowsocks");
        };
        assert_eq!(s22.cipher, "2022-blake3-aes-128-gcm");
        assert_eq!(s22.password, "aB1/cD2+eF3=gH4=");

        // Standard Base64 encoding of this payload contains '/' inside the encoded body.
        let legacy_inner = "aes-256-gcm:pw???@legacy.example:9000";
        let legacy_b64 = base64_text::encode_standard(legacy_inner.as_bytes());
        assert!(
            legacy_b64.contains('/'),
            "test fixture must contain '/': {legacy_b64}"
        );
        let legacy = format!("ss://{legacy_b64}#ss-legacy");
        let (doc_leg, _, reparsed_leg) = round_trip_uri(&legacy);
        assert_eq!(doc_leg, reparsed_leg);

        let plugin_raw = "shadow-tls;host=outer.example;password=p\\;w\\=1;version=3";
        let stls_uri = format!(
            "ss://{sip002_creds}@stls.example:443/?plugin={}#ss-stls",
            percent_encode_query_value(plugin_raw)
        );
        let (doc_stls, emitted_stls, reparsed_stls) = round_trip_uri(&stls_uri);
        assert_eq!(doc_stls.nodes.len(), 2);
        assert_eq!(
            doc_stls.nodes[0].dial.detour.as_deref(),
            Some("ss-stls-shadowtls")
        );
        assert!(doc_stls.nodes[1].auxiliary);
        assert!(emitted_stls.contains("plugin=shadow-tls"));
        assert_eq!(doc_stls, reparsed_stls);
    }

    #[test]
    fn trojan_hysteria_tuic_anytls_wireguard_socks_http_and_snell_round_trip() {
        let cases = [
            "trojan://tr-pw@tr.example:443?security=tls&sni=tr.example&alpn=h2&fp=chrome&shadow-tls-password=spw&shadow-tls-version=3&shadow-tls-sni=outer.tr#tr-stls",
            "trojan://tr-pw2@tr2.example:8443?security=none&type=ws&path=%2Ftr&host=tr2.example#tr-ws",
            "hy2://hy2-pw@hy2.example:443?sni=hy2.example&insecure=1&alpn=h3&obfs=salamander&obfs-password=salam&mport=20000-30000,40000&upmbps=50&downmbps=200&pinSHA256=7ea15b96ce1e4d4c76cbf48ee86ea7cca09653be4e982c054c56da347b0b9738#hy2-node",
            "hysteria://hy1.example:443?auth=hy-auth&peer=hy1.example&upmbps=30&downmbps=100&obfs=xplus&obfsParam=opw&insecure=1&alpn=h3#hy1-node",
            "tuic://44444444-4444-4444-4444-444444444444:tuic-pw@tuic.example:443?sni=tuic.example&alpn=h3&congestion_control=bbr&udp_relay_mode=native&zero_rtt_handshake=1&allow_insecure=1#tuic-node",
            "anytls://any-pw@any.example:443?sni=any.example&fp=safari&alpn=h2&insecure=1&idle_session_check_interval=30s&idle_session_timeout=60s&min_idle_session=2#any-node",
            "wg://priv/key+abc=@wg.example:51820?publickey=pub+key/xyz=&presharedkey=psk+123=&address=10.0.0.2/32,fd00::2/128&mtu=1420&reserved=1,2,3#wg-node",
            "socks://user:pass@socks.example:1080#socks-plain",
            "http://huser:hpass@proxy.example:80/#http-node",
            "https://proxy.example:443/#https-node",
            "snell://snell.example:6160?psk=snell-psk&version=4&obfs=http&obfs-host=obfs.example&reuse=1#snell-node",
        ];

        for raw in cases {
            let (doc, emitted, reparsed) = round_trip_uri(raw);
            assert_eq!(
                doc, reparsed,
                "round-trip mismatch for {raw}\nemitted: {emitted}"
            );
        }

        let b64_socks = format!(
            "socks5://{}@socks.example:1080#socks-b64",
            base64_text::encode_standard(b"buser:bpass")
        );
        let parsed_socks = parse_input(&b64_socks, "socks", Some(Format::Uri)).unwrap();
        let IrProtocol::Socks5(s5) = &parsed_socks.document.nodes[0].protocol else {
            panic!("expected socks5");
        };
        assert_eq!(s5.username.as_deref(), Some("buser"));
        assert_eq!(s5.password.as_deref(), Some("bpass"));

        let hy2_emitted = emit_document(
            &parse_input("hy2://pw@h.example:443#h", "h", Some(Format::Uri))
                .unwrap()
                .document,
            Format::Uri,
            &EmitOptions::default(),
        )
        .unwrap();
        assert!(hy2_emitted.content.starts_with("hysteria2://"));
        let wg_emitted = emit_document(
            &parse_input(
                "wg://priv@w.example:51820?publickey=pub#w",
                "w",
                Some(Format::Uri),
            )
            .unwrap()
            .document,
            Format::Uri,
            &EmitOptions::default(),
        )
        .unwrap();
        assert!(wg_emitted.content.starts_with("wireguard://"));
    }

    fn make_ss_detour(tag: &str, detour: &str) -> IrNode {
        let mut node = IrNode::new(
            tag,
            IrProtocol::Shadowsocks(ShadowsocksProxy {
                server: None,
                port: None,
                cipher: "aes-128-gcm".to_owned(),
                password: "pw".to_owned(),
                plugin: None,
                udp_over_tcp: None,
                multiplex: None,
            }),
        );
        node.dial.detour = Some(detour.to_owned());
        node
    }

    fn make_wg_peer(server: &str, public_key: &str) -> WireGuardPeer {
        WireGuardPeer {
            server: Some(server.to_owned()),
            port: Some(51820),
            public_key: public_key.to_owned(),
            preshared_key: None,
            allowed_ips: Vec::new(),
            persistent_keepalive_interval: None,
            reserved: None,
        }
    }

    fn sample_tls(server_name: &str) -> TlsOptions {
        TlsOptions {
            enabled: true,
            server_name: Some(server_name.to_owned()),
            ..TlsOptions::default()
        }
    }

    #[test]
    fn rejects_detour_shadowtls_edge_cases_awg_and_multipeer_wireguard() {
        let mut chained_vless = IrNode::new(
            "chained-vless",
            IrProtocol::Vless(Box::new(VlessProxy {
                server: "v.example".to_owned(),
                port: 443,
                uuid: "u".to_owned(),
                flow: None,
                encryption: None,
                packet_encoding: None,
                client_version: None,
                transport: None,
                tls: None,
                multiplex: None,
            })),
        );
        chained_vless.dial.detour = Some("relay".to_owned());

        let orphan_stls = make_shadowtls("orphan-stls", "s.example", 443, false);
        let mut chained_stls = make_shadowtls("chained-stls", "s.example", 443, false);
        chained_stls.dial.detour = Some("relay".to_owned());
        let ss_on_chained_stls = make_ss_detour("ss-chained-stls", "chained-stls");
        let insecure_stls = make_shadowtls("insecure-stls", "i.example", 443, true);
        let ss_on_insecure_stls = make_ss_detour("ss-insecure-stls", "insecure-stls");

        let awg = IrNode::new(
            "awg-node",
            IrProtocol::WireGuard(Box::new(WireGuardProxy {
                address_cidr: vec!["10.0.0.2/32".to_owned()],
                private_key: "priv".to_owned(),
                mtu: None,
                peers: vec![make_wg_peer("w.example", "pub")],
                awg: Some(AmneziaWgOptions {
                    jc: Some(4),
                    ..AmneziaWgOptions::default()
                }),
            })),
        );
        let multi_peer_wg = IrNode::new(
            "multi-wg",
            IrProtocol::WireGuard(Box::new(WireGuardProxy {
                address_cidr: Vec::new(),
                private_key: "priv".to_owned(),
                mtu: None,
                peers: vec![
                    make_wg_peer("w1.example", "pub1"),
                    make_wg_peer("w2.example", "pub2"),
                ],
                awg: None,
            })),
        );

        let doc = IrDocument {
            nodes: vec![
                chained_vless,
                orphan_stls,
                chained_stls,
                ss_on_chained_stls,
                insecure_stls,
                ss_on_insecure_stls,
                awg,
                multi_peer_wg,
            ],
        };
        let emitted = emit_document(&doc, Format::Uri, &EmitOptions::default()).unwrap();
        assert_eq!(emitted.content, "");
        assert_eq!(emitted.warnings.len(), 6);
        assert!(
            emitted
                .warnings
                .iter()
                .any(|w| w.contains("outer shadowtls node itself has a detour"))
        );
        assert!(
            emitted
                .warnings
                .iter()
                .any(|w| w.contains("shadowtls TLS options cannot be represented"))
        );
        assert!(
            emitted
                .warnings
                .iter()
                .any(|w| w.contains("unsupported detour \"relay\""))
        );
    }

    fn sample_unsupported_core_nodes() -> Vec<IrNode> {
        vec![
            IrNode::new("d", IrProtocol::Direct),
            IrNode::new("b", IrProtocol::Block),
            IrNode::new("ts", IrProtocol::Tailscale(TailscaleProxy::default())),
            IrNode::new(
                "ovpn",
                IrProtocol::OpenVpn(Box::new(OpenVpnProxy {
                    server: "o.example".to_owned(),
                    port: 1194,
                    dev: None,
                    proto: None,
                    username: None,
                    password: None,
                    ca_pem: Vec::new(),
                    client_certificate_pem: Vec::new(),
                    client_key_pem: Vec::new(),
                    control_wrap: None,
                    data_ciphers: Vec::new(),
                    data_ciphers_fallback: None,
                    auth: None,
                    compression_lzo: None,
                    mtu: None,
                    ping_interval: None,
                    ping_restart: None,
                    handshake_window: None,
                })),
            ),
            IrNode::new(
                "ssh",
                IrProtocol::Ssh(SshProxy {
                    server: "s.example".to_owned(),
                    port: 22,
                    username: "u".to_owned(),
                    password: None,
                    private_key: None,
                    private_key_passphrase: None,
                    host_key: Vec::new(),
                    host_key_algorithms: Vec::new(),
                }),
            ),
        ]
    }

    fn sample_unsupported_hiddify_nodes() -> Vec<IrNode> {
        vec![
            IrNode::new(
                "mieru",
                IrProtocol::Mieru(MieruProxy {
                    server: "m.example".to_owned(),
                    port: Some(443),
                    port_range: None,
                    transport: "TCP".to_owned(),
                    username: "u".to_owned(),
                    password: "p".to_owned(),
                    multiplexing: None,
                    handshake_mode: None,
                    traffic_pattern: None,
                }),
            ),
            IrNode::new(
                "sudoku",
                IrProtocol::Sudoku(Box::new(SudokuProxy {
                    server: "su.example".to_owned(),
                    port: 443,
                    key: "k".to_owned(),
                    aead_method: None,
                    padding_min: None,
                    padding_max: None,
                    table_type: None,
                    enable_pure_downlink: None,
                    custom_table: None,
                    custom_tables: Vec::new(),
                    multiplex: None,
                    http_mask: None,
                    tls: None,
                })),
            ),
            IrNode::new(
                "sq",
                IrProtocol::ShadowQuic(ShadowQuicProxy {
                    server: "sq.example".to_owned(),
                    port: 443,
                    username: "u".to_owned(),
                    password: "p".to_owned(),
                    server_name: None,
                    alpn: Vec::new(),
                    congestion_control: None,
                    udp_over_stream: None,
                    zero_rtt_handshake: None,
                }),
            ),
            IrNode::new(
                "tt",
                IrProtocol::TrustTunnel(TrustTunnelProxy {
                    server: "tt.example".to_owned(),
                    port: 443,
                    username: "u".to_owned(),
                    password: "p".to_owned(),
                    health_check: None,
                    quic: None,
                    quic_congestion_control: None,
                    tls: TlsOptions::default(),
                }),
            ),
            IrNode::new(
                "mq",
                IrProtocol::Masque(MasqueProxy {
                    server: "mq.example".to_owned(),
                    port: 443,
                    private_key: "k".to_owned(),
                    public_key: None,
                    ipv4: None,
                    ipv6: None,
                    uri: None,
                    server_name: None,
                    mtu: None,
                    insecure: false,
                    network: None,
                }),
            ),
        ]
    }

    #[test]
    fn skips_all_protocols_without_uri_representation() {
        let mut nodes = sample_unsupported_core_nodes();
        nodes.extend(sample_unsupported_hiddify_nodes());
        let count = nodes.len();
        let emitted =
            emit_document(&IrDocument { nodes }, Format::Uri, &EmitOptions::default()).unwrap();
        assert_eq!(emitted.content, "");
        assert_eq!(emitted.warnings.len(), count);
    }

    #[test]
    fn rejects_subscription_urls_malformed_uris_without_secret_leaks_and_oversized_base64() {
        let secret = "SUPER_SECRET_PASSWORD_987654";
        let input = format!(
            "https://example.com/sub\n\
             https://example.com:443/sub\n\
             https://example.com/\n\
             http://example.com\n\
             trojan://{secret}@bad.example:notaport#bad-port\n\
             vless://{secret}@missing-port.example#no-port\n\
             ss://{secret}\n\
             wg://{secret}@w.example:51820?publickey=p&jc=4#awg\n\
             ssh://{secret}@s.example:22#ssh\n\
             trojan://valid-ok@ok.example:443#ok\n"
        );

        let parsed = parse_input(&input, "mixed.uri", Some(Format::Uri)).unwrap();
        assert_eq!(parsed.document.nodes.len(), 1);
        assert_eq!(parsed.document.nodes[0].tag, "ok");
        assert_eq!(parsed.warnings.len(), 9);
        for warning in &parsed.warnings {
            assert!(
                !warning.contains(secret),
                "warning leaked secret: {warning}"
            );
        }

        let huge_encoded_len = (MAX_BASE64_OUTPUT_BYTES / 3 + 2) * 4;
        let huge = "A".repeat(huge_encoded_len);
        let err = parse_input(&huge, "huge.b64", Some(Format::Uri)).unwrap_err();
        assert!(matches!(err, TranspileError::Base64(_)));

        let dup = "trojan://a@a.example:443#same\ntrojan://b@b.example:443#same-2\ntrojan://c@c.example:443#same\ntrojan://d@d.example:443#same\n";
        let dup_parsed = parse_input(dup, "dup.uri", Some(Format::Uri)).unwrap();
        assert_eq!(dup_parsed.document.nodes[0].tag, "same");
        assert_eq!(dup_parsed.document.nodes[1].tag, "same-2");
        assert_eq!(dup_parsed.document.nodes[2].tag, "same-3");
        assert_eq!(dup_parsed.document.nodes[3].tag, "same-4");

        let conflict = "vless://u@h.example:443?security=none&pbk=abc#bad-reality\n\
                        hy2://pw@h.example:443?security=none#hy2-none\n\
                        tuic://u:p@h.example:443?security=none#tuic-none\n\
                        https://proxy.example:443/?security=none#https-none\n\
                        wg://priv@w.example:51820?publickey=p&header_protection_key=k#awg-ext\n";
        let conflict_parsed = parse_input(conflict, "conflict.uri", Some(Format::Uri)).unwrap();
        assert_eq!(conflict_parsed.document.nodes, Vec::<IrNode>::new());
        assert_eq!(conflict_parsed.warnings.len(), 5);

        let out = transpile(
            "hy2://pw@h.example:443?sni=h.example#auto\n",
            "auto",
            None,
            Format::Uri,
            &EmitOptions::default(),
        )
        .unwrap();
        assert!(out.content.starts_with("hysteria2://pw@h.example:443"));
        assert_eq!(out.warnings, Vec::<String>::new());
    }

    fn sample_proxy_and_quic_nodes() -> Vec<IrNode> {
        vec![
            IrNode::new(
                "http-plain",
                IrProtocol::Http(HttpProxy {
                    server: "p.example".to_owned(),
                    port: 8080,
                    username: Some("u".to_owned()),
                    password: Some("p".to_owned()),
                    tls: None,
                }),
            ),
            IrNode::new(
                "socks-plain",
                IrProtocol::Socks5(Socks5Proxy {
                    server: "s.example".to_owned(),
                    port: 1080,
                    username: None,
                    password: None,
                    tls: None,
                }),
            ),
            IrNode::new(
                "snell-v4",
                IrProtocol::Snell(SnellProxy {
                    server: "sn.example".to_owned(),
                    port: 6160,
                    version: 4,
                    psk: "psk".to_owned(),
                    reuse: Some(true),
                    obfs_mode: Some("tls".to_owned()),
                    obfs_host: Some("obfs.example".to_owned()),
                    obfs_password: None,
                    obfs_version: None,
                }),
            ),
            IrNode::new(
                "any",
                IrProtocol::AnyTls(AnyTlsProxy {
                    server: "a.example".to_owned(),
                    port: 443,
                    password: "pw".to_owned(),
                    idle_session_check_interval: Some(Duration::from_secs(30)),
                    idle_session_timeout: Some(Duration::from_secs(90)),
                    min_idle_session: Some(1),
                    tls: sample_tls("a.example"),
                }),
            ),
            IrNode::new(
                "tuic",
                IrProtocol::Tuic(TuicProxy {
                    server: "t.example".to_owned(),
                    port: 443,
                    uuid: "u".to_owned(),
                    password: Some("p".to_owned()),
                    heartbeat_ms: Some(10_000),
                    zero_rtt_handshake: Some(true),
                    udp_relay_mode: Some("quic".to_owned()),
                    congestion_control: Some("bbr".to_owned()),
                    udp_over_stream: Some(false),
                    tls: sample_tls("t.example"),
                }),
            ),
        ]
    }

    fn sample_hysteria_and_v2ray_nodes() -> Vec<IrNode> {
        vec![
            IrNode::new(
                "hy2",
                IrProtocol::Hysteria2(Hysteria2Proxy {
                    server: "h.example".to_owned(),
                    port: 443,
                    server_ports: vec![PortRange {
                        start: 20_000,
                        end: 20_100,
                    }],
                    hop_interval: Some("30s".to_owned()),
                    up_mbps: Some(20),
                    down_mbps: Some(100),
                    password: "pw".to_owned(),
                    obfs_salamander_password: Some("opw".to_owned()),
                    tls: sample_tls("h.example"),
                }),
            ),
            IrNode::new(
                "hy1",
                IrProtocol::Hysteria(HysteriaProxy {
                    server: "h1.example".to_owned(),
                    port: 443,
                    protocol: Some("udp".to_owned()),
                    up: "10 Mbps".to_owned(),
                    down: "50 Mbps".to_owned(),
                    obfs: Some("ob".to_owned()),
                    auth_str: Some("au".to_owned()),
                    tls: sample_tls("h1.example"),
                }),
            ),
            IrNode::new(
                "tr",
                IrProtocol::Trojan(Box::new(TrojanProxy {
                    server: "tr.example".to_owned(),
                    port: 443,
                    password: "pw".to_owned(),
                    transport: None,
                    tls: Some(sample_tls("tr.example")),
                    multiplex: None,
                })),
            ),
            IrNode::new(
                "vm",
                IrProtocol::Vmess(Box::new(VmessProxy {
                    server: "vm.example".to_owned(),
                    port: 443,
                    uuid: "u".to_owned(),
                    alter_id: 0,
                    cipher: "auto".to_owned(),
                    global_padding: None,
                    authenticated_length: None,
                    packet_encoding: None,
                    transport: None,
                    tls: None,
                    multiplex: None,
                })),
            ),
        ]
    }

    #[test]
    fn emits_direct_ir_structs_for_supported_protocols() {
        let mut nodes = sample_proxy_and_quic_nodes();
        nodes.extend(sample_hysteria_and_v2ray_nodes());
        let expected = nodes.len();
        let emitted =
            emit_document(&IrDocument { nodes }, Format::Uri, &EmitOptions::default()).unwrap();
        assert_eq!(emitted.warnings, Vec::<String>::new());
        assert_eq!(emitted.content.lines().count(), expected);
    }

    #[test]
    fn naive_uri_parses_default_port_aliases_and_rejects_bad_params() {
        let input = "naive+https://user%40a:p%3Ass@example.com?peer=sni.example.com&extra-headers=X-One%3A+1%0D%0AX-Two%3A+2&insecure-concurrency=2&uot=2&congestion_control=bbr&ech=AEX%2BDQ%3D%3D&padding=1#n1\n\
                     naive://alice:bob@alias.example.com?uot=true&insecure_concurrency=4#n2\n\
                     naive+quic://alice@quic.example.com:8443?uot=1&quic_congestion_control=bbr2#n3\n";
        let detected = uniconverter_core::detect_format(input).unwrap();
        assert_eq!(detected, Format::Uri);

        let parsed = parse_input(input, "naive.uri", Some(Format::Uri)).unwrap();
        assert_eq!(parsed.warnings, Vec::<String>::new());
        assert_eq!(parsed.document.nodes.len(), 3);

        let IrProtocol::Naive(n1) = &parsed.document.nodes[0].protocol else {
            panic!("expected naive");
        };
        assert_eq!(n1.port, 443);
        assert_eq!(n1.network, NaiveNetwork::Https);
        assert_eq!(n1.username.as_deref(), Some("user@a"));
        assert_eq!(n1.password.as_deref(), Some("p:ss"));
        assert_eq!(n1.tls.server_name.as_deref(), Some("sni.example.com"));
        assert_eq!(
            n1.extra_headers,
            vec![
                ("X-One".to_owned(), "1".to_owned()),
                ("X-Two".to_owned(), "2".to_owned()),
            ]
        );
        assert_eq!(n1.insecure_concurrency, Some(2));
        assert_eq!(n1.udp_over_tcp.unwrap().version, Some(2));
        assert_eq!(n1.quic_congestion_control.as_deref(), Some("bbr"));
        assert_eq!(
            n1.tls.ech.as_ref().and_then(|e| e.config_base64.as_deref()),
            Some("AEX+DQ==")
        );

        let emitted =
            emit_document(&parsed.document, Format::Uri, &EmitOptions::default()).unwrap();
        assert_eq!(emitted.warnings, Vec::<String>::new());
        assert!(
            emitted
                .content
                .contains("naive+https://user%40a:p%3Ass@example.com:443?")
        );
        assert!(
            emitted
                .content
                .contains("naive+https://alice:bob@alias.example.com:443?")
        );
        assert!(
            emitted
                .content
                .contains("naive+quic://alice@quic.example.com:8443?")
        );

        let reparsed = parse_input(&emitted.content, "re.uri", Some(Format::Uri)).unwrap();
        assert_eq!(reparsed.warnings, Vec::<String>::new());
        assert_eq!(reparsed.document, parsed.document);
    }

    #[test]
    fn naive_uri_rejects_bad_params_and_skips_unrepresentable_nodes() {
        let bad = "naive+https://u:p@example.com?insecure=1#bad1\n\
                   naive+https://u:p@example.com?allowInsecure=1#bad2\n\
                   naive+https://u:p@example.com?security=none#bad3\n\
                   naive+https://u:p@example.com?pbk=abc#bad4\n\
                   naive+https://u:p@example.com/path#bad5\n\
                   naive+https://u:p@example.com?extra-headers=X-A%3A1%0DInjected#bad6\n\
                   naive+https://u:p@example.com?extra-headers=X-A%3A1%00bad#bad7\n\
                   naive+https://u:p@example.com?alpn=h2#bad8\n\
                   naive+https://u:p@example.com?fp=chrome#bad9\n\
                   naive+https://u:p@example.com?pinSHA256=deadbeef#bad10\n\
                   naive+https://u:p@example.com?insecure=1&insecure=0#bad11\n\
                   naive+https://u:p@example.com?security=none&security=tls#bad12\n";
        let bad_parsed = parse_input(bad, "bad.uri", Some(Format::Uri)).unwrap();
        assert_eq!(bad_parsed.document.nodes, Vec::<IrNode>::new());
        assert_eq!(
            bad_parsed.warnings.len(),
            12,
            "warnings={:?}",
            bad_parsed.warnings
        );

        let make = |tag: &str, network: NaiveNetwork, tls: TlsOptions| {
            IrNode::new(
                tag,
                IrProtocol::Naive(NaiveProxy {
                    server: "example.com".to_owned(),
                    port: 443,
                    username: None,
                    password: None,
                    network,
                    insecure_concurrency: None,
                    extra_headers: Vec::new(),
                    udp_over_tcp: None,
                    quic_congestion_control: None,
                    stream_receive_window: None,
                    quic_session_receive_window: None,
                    idle_timeout_secs: None,
                    tunnel_timeout_secs: None,
                    tls,
                }),
            )
        };
        let enabled = TlsOptions {
            enabled: true,
            ..TlsOptions::default()
        };
        let mut detour_node = make("detour-naive", NaiveNetwork::Https, enabled.clone());
        detour_node.dial.detour = Some("front".to_owned());
        let skipped = emit_document(
            &IrDocument {
                nodes: vec![
                    make("http-naive", NaiveNetwork::Http, TlsOptions::default()),
                    make(
                        "ca-naive",
                        NaiveNetwork::Https,
                        TlsOptions {
                            ca_certificate_pem: vec!["CERT".to_owned()],
                            ..enabled.clone()
                        },
                    ),
                    detour_node,
                    make(
                        "insecure-naive",
                        NaiveNetwork::Https,
                        TlsOptions {
                            insecure: true,
                            ..enabled.clone()
                        },
                    ),
                    make(
                        "ech-query-only",
                        NaiveNetwork::Https,
                        TlsOptions {
                            ech: Some(EchOptions {
                                config_base64: None,
                                query_server_name: Some("ech.example.com".to_owned()),
                            }),
                            ..enabled
                        },
                    ),
                ],
            },
            Format::Uri,
            &EmitOptions::default(),
        )
        .unwrap();
        assert_eq!(skipped.content, "");
        assert_eq!(skipped.warnings.len(), 5, "warnings={:?}", skipped.warnings);
    }
}
