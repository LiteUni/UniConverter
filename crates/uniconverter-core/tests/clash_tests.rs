//! Integration tests for the bidirectional Clash / mihomo YAML and JSON codec.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use serde_json::{Value, json};
    use uniconverter_core::ir::{
        self, AmneziaWgOptions, BrutalSpeed, DialOptions, IpStrategy, IrDocument, IrNode,
        IrProtocol, MkcpHeader, MuxProtocol, NaiveNetwork, NaiveProxy, OpenVpnControlWrapType,
        OpenVpnProxy, PortRange, RangeOrInt, ShadowTlsProxy, ShadowsocksProxy, Sip003Plugin,
        SnellProxy, TlsOptions, Transport, UdpOverTcp, XhttpMode,
    };
    use uniconverter_core::{
        EmitOptions, Format, TranspileError, emit_document, parse_input, transpile,
    };

    const CLASH_FIXTURE: &str = include_str!("fixtures/clash.yaml");
    const SHA256_UPPER: &str = "7EA15B96CE1E4D4C76CBF48EE86EA7CCA09653BE4E982C054C56DA347B0B9738";
    const SHA256_LOWER: &str = "7ea15b96ce1e4d4c76cbf48ee86ea7cca09653be4e982c054c56da347b0b9738";
    const SHA256_COLONS: &str = "7E:A1:5B:96:CE:1E:4D:4C:76:CB:F4:8E:E8:6E:A7:CC:A0:96:53:BE:4E:98:2C:05:4C:56:DA:34:7B:0B:97:38";

    fn parse_clash(input: &str) -> (IrDocument, Vec<String>) {
        let out = parse_input(input, "test.yaml", Some(Format::Clash)).unwrap();
        (out.document, out.warnings)
    }

    fn round_trip_yaml_and_json(input: &str) -> (IrDocument, Vec<String>, String, String) {
        let (ir1, parse_warnings) = parse_clash(input);

        let yaml_out = emit_document(&ir1, Format::Clash, &EmitOptions::default()).unwrap();
        assert!(
            yaml_out.warnings.is_empty(),
            "unexpected yaml emit warnings: {:?}",
            yaml_out.warnings
        );
        let (ir_from_yaml, yaml_reparse_warnings) = parse_clash(&yaml_out.content);
        assert!(
            yaml_reparse_warnings.is_empty(),
            "unexpected yaml reparse warnings: {yaml_reparse_warnings:?}\nyaml:\n{}",
            yaml_out.content
        );
        assert_eq!(
            ir_from_yaml, ir1,
            "YAML round-trip mismatch:\n{}",
            yaml_out.content
        );

        let json_opts = EmitOptions {
            clash_json: true,
            ..EmitOptions::default()
        };
        let json_out = emit_document(&ir1, Format::Clash, &json_opts).unwrap();
        assert!(
            json_out.warnings.is_empty(),
            "unexpected json emit warnings: {:?}",
            json_out.warnings
        );
        let (ir_from_json, json_reparse_warnings) = parse_clash(&json_out.content);
        assert!(
            json_reparse_warnings.is_empty(),
            "unexpected json reparse warnings: {json_reparse_warnings:?}\njson:\n{}",
            json_out.content
        );
        assert_eq!(
            ir_from_json, ir1,
            "JSON round-trip mismatch:\n{}",
            json_out.content
        );

        (ir1, parse_warnings, yaml_out.content, json_out.content)
    }

    #[test]
    fn round_trips_reference_fixture_and_ignores_non_proxies_sections() {
        let (fixture_ir, warnings, yaml_text, json_text) = round_trip_yaml_and_json(CLASH_FIXTURE);
        assert!(warnings.is_empty(), "warnings={warnings:?}");
        assert_eq!(fixture_ir.nodes.len(), 2);
        assert_eq!(fixture_ir.nodes[0].tag, "test-ss");
        assert_eq!(fixture_ir.nodes[1].tag, "test-vmess");
        assert!(!yaml_text.contains("proxy-groups"));
        let json_val: Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(json_val.as_object().unwrap().len(), 1);
        assert!(json_val.get("proxies").is_some());

        let with_extras = format!(
            "port: 7890\ndns:\n  enable: true\n{CLASH_FIXTURE}\nproxy-groups:\n  - name: Auto\n    type: select\n    proxies: [test-ss]\nrules:\n  - MATCH,Auto\n"
        );
        let (extras_ir, extras_warnings) = parse_clash(&with_extras);
        assert!(extras_warnings.is_empty(), "warnings={extras_warnings:?}");
        assert_eq!(extras_ir, fixture_ir);

        let transpiled = transpile(
            &with_extras,
            "clash.yaml",
            None,
            Format::Clash,
            &EmitOptions {
                clash_json: true,
                ..EmitOptions::default()
            },
        )
        .unwrap();
        let (reparsed, _) = parse_clash(&transpiled.content);
        assert_eq!(reparsed, fixture_ir);
    }

    #[test]
    fn preserves_numeric_strings_leading_zeros_keywords_and_null_optionals() {
        let yaml = r#"
proxies:
  - name: 0123
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: b831381d-678a-4521-a398-a97113b03679
    tls: true
    servername: deprecated.example
    sni: preferred.example
    client-fingerprint: chrome
    fingerprint: 7E:A1:5B:96:CE:1E:4D:4C:76:CB:F4:8E:E8:6E:A7:CC:A0:96:53:BE:4E:98:2C:05:4C:56:DA:34:7B:0B:97:38
    reality-opts:
      public-key: pubkey
      short-id: 001234
      spider-x: /spider
    ech-opts:
      enable: true
      config: "-----BEGIN ECH CONFIGS-----\nAEX+DQ==\n-----END ECH CONFIGS-----"
      query-server-name: ech.example
    flow: null
    encryption: none
  - name: yes
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: 123456
    udp-over-tcp: null
"#;
        let (ir, warnings, emitted_yaml, emitted_json) = round_trip_yaml_and_json(yaml);
        assert!(warnings.is_empty(), "warnings={warnings:?}");
        assert_eq!(ir.nodes.len(), 2);

        let IrProtocol::Vless(vless) = &ir.nodes[0].protocol else {
            panic!("expected vless");
        };
        assert_eq!(ir.nodes[0].tag, "0123");
        assert_eq!(vless.flow, None);
        assert_eq!(vless.encryption, None);
        let tls_opts = vless.tls.as_ref().unwrap();
        assert_eq!(tls_opts.server_name.as_deref(), Some("preferred.example"));
        assert_eq!(tls_opts.utls_fingerprint.as_deref(), Some("chrome"));
        assert_eq!(
            tls_opts.pinned_cert_sha256,
            vec![ir::parse_sha256_hex(SHA256_COLONS).unwrap()]
        );
        let reality = tls_opts.reality.as_ref().unwrap();
        assert_eq!(reality.short_id.as_deref(), Some("001234"));
        assert_eq!(reality.spider_x.as_deref(), Some("/spider"));
        let ech = tls_opts.ech.as_ref().unwrap();
        assert_eq!(ech.config_base64.as_deref(), Some("AEX+DQ=="));
        assert_eq!(ech.query_server_name.as_deref(), Some("ech.example"));

        assert!(emitted_yaml.contains("name: \"0123\""));
        assert!(emitted_yaml.contains("name: \"yes\""));
        assert!(emitted_yaml.contains("password: \"123456\""));
        assert!(emitted_yaml.contains("short-id: \"001234\""));
        assert!(emitted_yaml.contains(&format!("fingerprint: {SHA256_LOWER}")));
        assert!(emitted_yaml.contains("config: AEX+DQ=="));
        assert!(!emitted_yaml.contains("BEGIN ECH CONFIGS"));

        let json_val: Value = serde_json::from_str(&emitted_json).unwrap();
        assert_eq!(json_val["proxies"][1]["password"], json!("123456"));
        assert_eq!(
            json_val["proxies"][0]["reality-opts"]["short-id"],
            json!("001234")
        );
        assert_eq!(json_val["proxies"][0]["fingerprint"], json!(SHA256_LOWER));
    }

    #[test]
    fn warns_and_drops_non_hex_fingerprint_and_incomplete_mtls_pair() {
        let input = json!({
            "proxies": [
                {
                    "name": "bad-fp",
                    "type": "trojan",
                    "server": "1.2.3.4",
                    "port": 443,
                    "password": "pw",
                    "fingerprint": "chrome",
                    "certificate": "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
                },
                {
                    "name": "good-fp",
                    "type": "trojan",
                    "server": "1.2.3.4",
                    "port": 443,
                    "password": "pw",
                    "fingerprint": SHA256_UPPER,
                    "certificate": "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
                    "private-key": "-----BEGIN PRIVATE KEY-----\nxyz\n-----END PRIVATE KEY-----",
                },
                {
                    "name": "http-tls-off",
                    "type": "http",
                    "server": "1.2.3.4",
                    "port": 8080,
                    "tls": false,
                    "fingerprint": "chrome",
                }
            ]
        });
        let (ir, warnings) = parse_clash(&input.to_string());
        assert_eq!(ir.nodes.len(), 3);
        assert_eq!(warnings.len(), 2, "warnings={warnings:?}");
        assert!(warnings[0].contains("non-SHA-256 hex fingerprint"));
        assert!(warnings[1].contains("incomplete mutual-TLS"));

        let IrProtocol::Trojan(bad) = &ir.nodes[0].protocol else {
            panic!("expected trojan");
        };
        assert_eq!(
            bad.tls.as_ref().unwrap().pinned_cert_sha256,
            Vec::<[u8; 32]>::new()
        );
        assert!(bad.tls.as_ref().unwrap().client_identity.is_none());

        let IrProtocol::Trojan(good) = &ir.nodes[1].protocol else {
            panic!("expected trojan");
        };
        assert_eq!(good.tls.as_ref().unwrap().pinned_cert_sha256.len(), 1);
        assert!(good.tls.as_ref().unwrap().client_identity.is_some());
    }

    #[test]
    fn round_trips_shadowtls_unfold_and_fold_and_warns_on_shared_or_orphan() {
        let input = json!({
            "proxies": [
                {
                    "name": "ss-stls",
                    "type": "ss",
                    "server": "1.2.3.4",
                    "port": 443,
                    "cipher": "2022-blake3-aes-128-gcm",
                    "password": "inner-password",
                    "plugin": "shadow-tls",
                    "client-fingerprint": "chrome",
                    "dialer-proxy": "upstream",
                    "interface-name": "eth0",
                    "routing-mark": 42,
                    "tfo": true,
                    "mptcp": true,
                    "ip-version": "ipv4-prefer",
                    "udp": false,
                    "udp-over-tcp": true,
                    "udp-over-tcp-version": 2,
                    "plugin-opts": {
                        "host": "cloud.example.com",
                        "password": "stls-password",
                        "version": "3"
                    }
                }
            ]
        });

        let (ir, warnings, _yaml, emitted_json) = round_trip_yaml_and_json(&input.to_string());
        assert!(warnings.is_empty(), "warnings={warnings:?}");
        assert_eq!(ir.nodes.len(), 2);

        let inner = &ir.nodes[0];
        let shell = &ir.nodes[1];
        assert_eq!(inner.tag, "ss-stls");
        assert!(!inner.auxiliary);
        assert_eq!(inner.dial.detour.as_deref(), Some("ss-stls-shadowtls"));
        assert_eq!(inner.dial.udp_enabled, Some(false));
        let IrProtocol::Shadowsocks(ss) = &inner.protocol else {
            panic!("expected shadowsocks");
        };
        assert_eq!(ss.server, None);
        assert_eq!(ss.port, None);
        assert_eq!(ss.udp_over_tcp.unwrap().version, Some(2));

        assert_eq!(shell.tag, "ss-stls-shadowtls");
        assert!(shell.auxiliary);
        assert_eq!(shell.dial.detour.as_deref(), Some("upstream"));
        assert_eq!(shell.dial.ip_version, Some(IpStrategy::PreferIpv4));
        let IrProtocol::ShadowTls(stls) = &shell.protocol else {
            panic!("expected shadowtls");
        };
        assert_eq!(stls.version, 3);
        assert_eq!(stls.password.as_deref(), Some("stls-password"));
        assert_eq!(stls.tls.server_name.as_deref(), Some("cloud.example.com"));
        assert_eq!(stls.tls.utls_fingerprint.as_deref(), Some("chrome"));

        let emitted: Value = serde_json::from_str(&emitted_json).unwrap();
        assert_eq!(emitted["proxies"].as_array().unwrap().len(), 1);
        assert_eq!(emitted["proxies"][0]["type"], json!("ss"));
        assert_eq!(emitted["proxies"][0]["plugin"], json!("shadow-tls"));
        assert_eq!(emitted["proxies"][0]["plugin-opts"]["version"], json!(3));
    }

    #[test]
    fn warns_and_skips_shared_orphan_and_mismatched_shadowtls_nodes() {
        let make_stls = |tag: &str, server: &str, port: u16| {
            IrNode::new(
                tag,
                IrProtocol::ShadowTls(ShadowTlsProxy {
                    server: server.to_owned(),
                    port,
                    version: 3,
                    password: Some("spw".to_owned()),
                    tls: TlsOptions {
                        enabled: true,
                        ..TlsOptions::default()
                    },
                }),
            )
        };
        let make_ss = |tag: &str, server: Option<&str>, port: Option<u16>, detour: &str| {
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
            node.dial.detour = Some(detour.to_owned());
            node
        };
        let doc = IrDocument {
            nodes: vec![
                make_stls("shared-stls", "a.example", 443),
                make_ss("ss-1", None, None, "shared-stls"),
                make_ss("ss-2", None, None, "shared-stls"),
                make_stls("orphan-stls", "b.example", 443),
                make_stls("mismatch-stls", "c.example", 443),
                make_ss("ss-mismatch", Some("d.example"), Some(443), "mismatch-stls"),
                IrNode::new("keep-me", IrProtocol::Direct),
            ],
        };
        let emit_out = emit_document(
            &doc,
            Format::Clash,
            &EmitOptions {
                clash_json: true,
                ..EmitOptions::default()
            },
        )
        .unwrap();
        let emitted_val: Value = serde_json::from_str(&emit_out.content).unwrap();
        assert_eq!(emitted_val["proxies"].as_array().unwrap().len(), 1);
        assert_eq!(emitted_val["proxies"][0]["name"], json!("keep-me"));
        assert_eq!(
            emit_out.warnings.len(),
            6,
            "warnings={:?}",
            emit_out.warnings
        );
    }

    #[test]
    fn round_trips_basic_protocols_and_openvpn() {
        let proxies = vec![
            serde_json::from_str::<Value>(r#"{"name":"anytls-01","type":"anytls","server":"1.2.3.4","port":443,"password":"secret","tfo":true,"mptcp":true,"idle-session-check-interval":0,"idle-session-timeout":300,"min-idle-session":2,"alpn":["h2"]}"#).unwrap(),
            serde_json::from_str::<Value>(r#"{"name":"direct-01","type":"direct","interface-name":"en0","routing-mark":7}"#).unwrap(),
            serde_json::from_str::<Value>(r#"{"name":"reject-01","type":"reject","interface-name":"lo0"}"#).unwrap(),
            serde_json::from_str::<Value>(r#"{"name":"http-01","type":"http","server":"10.0.0.1","port":443,"username":"u","password":"p","tls":true,"sni":"http.example"}"#).unwrap(),
            serde_json::from_str::<Value>(r#"{"name":"socks-01","type":"socks5","server":"10.0.0.2","port":1080,"username":"u","password":"p","tls":true,"sni":"socks.example"}"#).unwrap(),
            serde_json::from_str::<Value>(r#"{"name":"ssh-01","type":"ssh","server":"10.0.0.3","port":22,"username":"root","private-key":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----","private-key-passphrase":"pass","host-key":["ssh-ed25519 AAAA"],"host-key-algorithms":["ssh-ed25519"]}"#).unwrap(),
            serde_json::from_str::<Value>(r#"{"name":"snell-01","type":"snell","server":"1.2.3.4","port":443,"psk":"psk","version":"4","reuse":true,"obfs-opts":{"mode":"tls","host":"example.com"}}"#).unwrap(),
            serde_json::from_str::<Value>(r#"{"name":"ts-01","type":"tailscale","auth-key":"tskey-1","control-url":"https://hs.example","state-dir":"/var/lib/ts","ephemeral":true,"hostname":"node1","accept-routes":true,"exit-node":"exit1","exit-node-allow-lan-access":true}"#).unwrap(),
            serde_json::from_str::<Value>(r#"{"name":"ovpn-01","type":"openvpn","server":"vpn.example","dev":"tun","proto":"udp","username":"alice","password":"bob","ca":"-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----","cert":"-----BEGIN CERTIFICATE-----\ncert\n-----END CERTIFICATE-----","key":"-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----","tls-auth":"-----BEGIN OpenVPN Static key V1-----\nta\n-----END OpenVPN Static key V1-----","key-direction":"client","data-ciphers":["AES-256-GCM"],"cipher":"AES-128-CBC","auth":"SHA256","comp-lzo":"no","mtu":1400,"ping":10,"ping-restart":60,"handshake-timeout":30}"#).unwrap(),
        ];
        let input = json!({ "proxies": proxies });

        let (ir, warnings, _yaml, _json) = round_trip_yaml_and_json(&input.to_string());
        assert!(warnings.is_empty(), "warnings={warnings:?}");
        assert_eq!(ir.nodes.len(), 9);

        let IrProtocol::AnyTls(anytls) = &ir.nodes[0].protocol else {
            panic!("expected anytls");
        };
        assert_eq!(anytls.idle_session_check_interval, Some(Duration::ZERO));
        assert_eq!(anytls.idle_session_timeout, Some(Duration::from_secs(300)));

        let IrProtocol::OpenVpn(ovpn) = &ir.nodes[8].protocol else {
            panic!("expected openvpn");
        };
        assert_eq!(ovpn.port, 1194);
        assert_eq!(
            ovpn.control_wrap.as_ref().unwrap().wrap_type,
            OpenVpnControlWrapType::TlsAuth
        );
        assert_eq!(ovpn.data_ciphers_fallback.as_deref(), Some("AES-128-CBC"));
    }

    #[test]
    fn round_trips_shadowsocks_and_tls_stream_protocols() {
        let proxies = vec![
            serde_json::from_str::<Value>(r#"{"name":"ss-obfs","type":"ss","server":"1.2.3.4","port":8388,"cipher":"aes-256-gcm","password":"pw","plugin":"obfs","plugin-opts":{"mode":"http","host":"obfs.example"}}"#).unwrap(),
            serde_json::from_str::<Value>(r#"{"name":"ss-v2ray","type":"ss","server":"1.2.3.4","port":443,"cipher":"2022-blake3-aes-256-gcm","password":"pw","plugin":"v2ray-plugin","plugin-opts":{"mode":"websocket","tls":true,"host":"cdn.example","path":"/ws","mux":true},"smux":{"enabled":true,"protocol":"yamux","max-connections":4,"min-streams":2,"max-streams":16,"padding":true,"brutal-opts":{"enabled":true,"up":50,"down":100}}}"#).unwrap(),
            serde_json::from_str::<Value>(r#"{"name":"hy1-01","type":"hysteria","server":"1.2.3.4","port":443,"protocol":"faketcp","up":"50 Mbps","down":"100 Mbps","obfs":"key","auth-str":"tok"}"#).unwrap(),
            serde_json::from_str::<Value>(r#"{"name":"hy2-01","type":"hysteria2","server":"1.2.3.4","port":8443,"password":"pw","ports":"10000-20000/30000,40000","hop-interval":"30s","up":"80 Mbps","down":"400 Mbps","obfs":"salamander","obfs-password":"obfs-pw"}"#).unwrap(),
            serde_json::from_str::<Value>(r#"{"name":"trojan-01","type":"trojan","server":"1.2.3.4","port":443,"password":"pw","network":"ws","ws-opts":{"path":"/ws","headers":{"Host":"ws.example"},"max-early-data":2048,"early-data-header-name":"Sec-WebSocket-Protocol"}}"#).unwrap(),
            serde_json::from_str::<Value>(r#"{"name":"tuic-01","type":"tuic","server":"1.2.3.4","port":443,"uuid":"b831381d-678a-4521-a398-a97113b03679","password":"pw","heartbeat-interval":10000,"reduce-rtt":true,"udp-relay-mode":"native","congestion-controller":"bbr","udp-over-stream":true}"#).unwrap(),
        ];
        let input = json!({ "proxies": proxies });

        let (ir, warnings, _yaml, _json) = round_trip_yaml_and_json(&input.to_string());
        assert!(warnings.is_empty(), "warnings={warnings:?}");
        assert_eq!(ir.nodes.len(), 6);

        let IrProtocol::Shadowsocks(ss_v2ray) = &ir.nodes[1].protocol else {
            panic!("expected ss");
        };
        assert_eq!(
            ss_v2ray.multiplex.as_ref().unwrap().protocol,
            Some(MuxProtocol::Yamux)
        );
        assert_eq!(
            ss_v2ray.multiplex.as_ref().unwrap().brutal,
            Some(BrutalSpeed {
                up_mbps: 50,
                down_mbps: 100,
            })
        );

        let IrProtocol::Hysteria2(hy2) = &ir.nodes[3].protocol else {
            panic!("expected hysteria2");
        };
        assert_eq!(
            hy2.server_ports,
            vec![
                PortRange {
                    start: 10000,
                    end: 20000,
                },
                PortRange {
                    start: 30000,
                    end: 30000,
                },
                PortRange {
                    start: 40000,
                    end: 40000,
                },
            ]
        );
        assert_eq!(hy2.up_mbps, Some(80));
        assert_eq!(hy2.down_mbps, Some(400));
    }

    #[test]
    fn round_trips_vmess_transports() {
        let proxies = vec![
            json!({
                "name": "vmess-kcp",
                "type": "vmess",
                "server": "1.2.3.4",
                "port": 443,
                "uuid": "b831381d-678a-4521-a398-a97113b03679",
                "alterId": "0",
                "cipher": "auto",
                "global-padding": true,
                "authenticated-length": true,
                "packet-encoding": "xudp",
                "network": "kcp",
                "mkcp-opts": {
                    "mtu": 1350, "tti": 20, "uplink-capacity": 5, "downlink-capacity": 20,
                    "congestion": true, "read-buffer": 2, "write-buffer": 4,
                    "seed": "kcp-seed", "header": "wechat-video"
                }
            }),
            json!({
                "name": "vmess-httpupgrade",
                "type": "vmess",
                "server": "1.2.3.4",
                "port": 443,
                "uuid": "b831381d-678a-4521-a398-a97113b03679",
                "alterId": 0,
                "cipher": "aes-128-gcm",
                "network": "ws",
                "ws-opts": {
                    "path": "/up",
                    "headers": { "Host": "up.example" },
                    "v2ray-http-upgrade": true,
                    "v2ray-http-upgrade-fast-open": true
                }
            }),
            json!({
                "name": "vmess-http",
                "type": "vmess",
                "server": "1.2.3.4",
                "port": 80,
                "uuid": "b831381d-678a-4521-a398-a97113b03679",
                "alterId": 0,
                "cipher": "none",
                "network": "http",
                "http-opts": { "method": "PUT", "path": ["/a", "/b"], "headers": { "X-Key": ["v1", "v2"] } }
            }),
            json!({
                "name": "vmess-h2",
                "type": "vmess",
                "server": "1.2.3.4",
                "port": 443,
                "uuid": "b831381d-678a-4521-a398-a97113b03679",
                "alterId": 0,
                "cipher": "auto",
                "tls": true,
                "network": "h2",
                "h2-opts": { "host": ["h2.example"], "path": "/h2" }
            }),
        ];
        let input = json!({ "proxies": proxies });

        let (ir, warnings, _yaml, _json) = round_trip_yaml_and_json(&input.to_string());
        assert_eq!(warnings, Vec::<String>::new());
        assert_eq!(ir.nodes.len(), 4);

        let IrProtocol::Vmess(vmess_kcp) = &ir.nodes[0].protocol else {
            panic!("expected vmess");
        };
        let Some(Transport::Mkcp(mkcp)) = &vmess_kcp.transport else {
            panic!("expected mkcp");
        };
        assert_eq!(mkcp.header, Some(MkcpHeader::WechatVideo));
        assert_eq!(mkcp.seed.as_deref(), Some("kcp-seed"));
    }

    #[test]
    fn round_trips_vless_xhttp_and_download_settings() {
        let proxies = vec![
            serde_json::from_str::<Value>(
                r#"{"name":"vless-xhttp","type":"vless","server":"up.example","port":443,"uuid":"b831381d-678a-4521-a398-a97113b03679","tls":true,"sni":"up.example","encryption":"mlkem768x25519plus.native.0rtt.key","client-version":"25.1","packet-encoding":"packetaddr","network":"xhttp","xhttp-opts":{"mode":"packet-up","path":"/xhttp","headers":{"Host":"hdr.example","X-Up":"1"},"no-grpc-header":true,"x-padding-bytes":"100-1000","x-padding-obfs-mode":true,"x-padding-key":"pad","x-padding-header":"X-Pad","x-padding-placement":"query","x-padding-method":"repeat-x","uplink-http-method":"POST","session-placement":"path","session-key":"sid","seq-placement":"query","seq-key":"seq","uplink-data-placement":"body","uplink-data-key":"data","uplink-chunk-size":4096,"sc-max-each-post-bytes":"1000000","sc-min-posts-interval-ms":30,"reuse-settings":{"max-concurrency":"16-32","c-max-reuse-times":0,"h-max-request-times":"600-900","h-max-reusable-secs":"1800-3000","h-keep-alive-period":60},"download-settings":{"server":"down.example","port":8443,"path":"/dl","headers":{"Host":"dl.example","X-Down":"2"},"reuse-settings":{"max-connections":2},"servername":"dl-sni.example","alpn":["h2"],"skip-cert-verify":true}}}"#,
            )
            .unwrap(),
            json!({
                "name": "vless-xhttp-dl-notls",
                "type": "vless",
                "server": "up.example",
                "port": 443,
                "uuid": "b831381d-678a-4521-a398-a97113b03679",
                "tls": true,
                "network": "xhttp",
                "xhttp-opts": {
                    "mode": "stream-up",
                    "download-settings": { "server": "plain.example", "port": 80, "tls": false }
                }
            }),
        ];
        let input = json!({ "proxies": proxies });

        let (ir, warnings, _yaml, _json) = round_trip_yaml_and_json(&input.to_string());
        assert_eq!(warnings, Vec::<String>::new());
        assert_eq!(ir.nodes.len(), 2);

        let IrProtocol::Vless(vless) = &ir.nodes[0].protocol else {
            panic!("expected vless");
        };
        let Some(Transport::Xhttp(xhttp)) = &vless.transport else {
            panic!("expected xhttp");
        };
        assert_eq!(xhttp.mode, Some(XhttpMode::PacketUp));
        assert_eq!(xhttp.host.as_deref(), Some("hdr.example"));
        assert!(!xhttp.headers.contains_key("Host"));
        let dl = xhttp.download_settings.as_ref().unwrap();
        assert_eq!(dl.host.as_deref(), Some("dl.example"));
        assert_eq!(
            dl.tls.as_ref().unwrap().server_name.as_deref(),
            Some("dl-sni.example")
        );

        let IrProtocol::Vless(vless_dl_plain) = &ir.nodes[1].protocol else {
            panic!("expected vless");
        };
        let Some(Transport::Xhttp(xhttp_dl_plain)) = &vless_dl_plain.transport else {
            panic!("expected xhttp");
        };
        assert!(
            xhttp_dl_plain
                .download_settings
                .as_ref()
                .unwrap()
                .tls
                .is_none()
        );
    }

    #[test]
    fn round_trips_wireguard_and_amnezia_wg() {
        let input = json!({
            "proxies": [{
                "name": "awg-multi",
                "type": "wireguard",
                "private-key": "privkey",
                "ip": "10.0.0.2",
                "ipv6": "fd00::2/64",
                "mtu": 1280,
                "peers": [
                    {
                        "server": "1.1.1.1", "port": 51820, "public-key": "pub1",
                        "pre-shared-key": "psk1", "allowed-ips": ["0.0.0.0/0"],
                        "persistent-keepalive": 25, "reserved": [1, 2, 3]
                    },
                    {
                        "server": "2.2.2.2", "port": 51821, "public-key": "pub2",
                        "allowed-ips": ["::/0"], "reserved": "BAUG"
                    }
                ],
                "amnezia-wg-option": {
                    "jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "s2": 20, "s3": 0,
                    "h1": "100-200", "h2": 300, "i1": "sig1", "header-protection-key": "hpk",
                    "content-padding-addition": "10-20", "rekey-after-time": 120,
                    "random-trailers": true, "disable-cookies": false
                }
            }]
        });

        let (ir, warnings, _yaml, _json) = round_trip_yaml_and_json(&input.to_string());
        assert_eq!(warnings, Vec::<String>::new());
        let IrProtocol::WireGuard(wg) = &ir.nodes[0].protocol else {
            panic!("expected wireguard");
        };
        assert_eq!(wg.address_cidr, vec!["10.0.0.2/32", "fd00::2/64"]);
        assert_eq!(wg.peers[1].reserved, Some(vec![4, 5, 6]));
        let awg = wg.awg.as_ref().unwrap();
        assert_eq!(awg.s3, None);
        assert_eq!(awg.h1, Some(RangeOrInt::Range("100-200".to_owned())));
        assert_eq!(awg.h2, Some(RangeOrInt::Int(300)));
        assert_eq!(awg.random_trailers, Some(true));
        assert_eq!(awg.disable_cookies, None);
    }

    #[test]
    fn round_trips_mieru_sudoku_shadowquic_trusttunnel_and_masque() {
        let proxies = vec![
            json!({
                "name": "mieru-01", "type": "mieru", "server": "203.0.113.10",
                "port-range": "2000-2010", "transport": "tcp", "username": "alice",
                "password": "secret", "multiplexing": "MULTIPLEXING_HIGH",
                "handshake-mode": "HANDSHAKE_NO_WAIT", "traffic-pattern": "pat"
            }),
            json!({
                "name": "sudoku-nested", "type": "sudoku", "server": "1.2.3.4", "port": 443,
                "key": "sudokukey", "aead-method": "chacha20-poly1305",
                "padding-min": 0, "padding-max": 100, "table-type": "prefer_ascii",
                "enable-pure-downlink": true, "custom-table": "tbl", "custom-tables": ["t1", "t2"],
                "multiplex": "auto", "http-mask": false, "sni": "sudoku.example",
                "httpmask": { "mode": "ws", "host": "mask.example", "path-root": " /root ", "tls": true, "multiplex": "on" }
            }),
            json!({
                "name": "sudoku-disabled", "type": "sudoku", "server": "1.2.3.4", "port": 443,
                "key": "sudokukey", "httpmask": { "disable": true }
            }),
            json!({
                "name": "sq-01", "type": "shadowquic", "server": "1.2.3.4", "port": 443,
                "username": "u", "password": "p", "sni": "sq.example", "alpn": ["h3"],
                "congestion-controller": "reno", "udp-over-stream": true, "zero-rtt": true
            }),
            json!({
                "name": "tt-01", "type": "trusttunnel", "server": "1.2.3.4", "port": 443,
                "username": "u", "password": "p", "health-check": true, "quic": true,
                "congestion-controller": "bbr", "sni": "tt.example"
            }),
            json!({
                "name": "masque-v6", "type": "masque", "server": "[2001:db8::1]", "port": 443,
                "private-key": "mpriv", "public-key": "mpub", "ip": "172.16.0.2/32",
                "ipv6": "2606:4700::2/128", "uri": "https://example.com/.well-known/masque",
                "sni": "engage.cloudflareclient.com", "mtu": 1280, "skip-cert-verify": true, "network": "h2"
            }),
        ];
        let input = json!({ "proxies": proxies });

        let (ir, warnings, _yaml, _json) = round_trip_yaml_and_json(&input.to_string());
        assert_eq!(warnings, Vec::<String>::new());
        assert_eq!(ir.nodes.len(), 6);

        let IrProtocol::Sudoku(sudoku_nested) = &ir.nodes[1].protocol else {
            panic!("expected sudoku");
        };
        assert_eq!(sudoku_nested.multiplex.as_deref(), Some("on"));
        let mask = sudoku_nested.http_mask.as_ref().unwrap();
        assert!(mask.enabled);
        assert_eq!(mask.path_root.as_deref(), Some("/root"));
        assert_eq!(
            mask.tls.as_ref().unwrap().server_name.as_deref(),
            Some("sudoku.example")
        );

        let IrProtocol::Sudoku(sudoku_disabled) = &ir.nodes[2].protocol else {
            panic!("expected sudoku");
        };
        assert!(!sudoku_disabled.http_mask.as_ref().unwrap().enabled);

        let IrProtocol::ShadowQuic(sq) = &ir.nodes[3].protocol else {
            panic!("expected shadowquic");
        };
        assert_eq!(sq.congestion_control.as_deref(), Some("new_reno"));

        let IrProtocol::Masque(masque) = &ir.nodes[5].protocol else {
            panic!("expected masque");
        };
        assert_eq!(masque.server, "2001:db8::1");
        assert_eq!(masque.ipv4.as_deref(), Some("172.16.0.2"));
        assert_eq!(masque.ipv6.as_deref(), Some("2606:4700::2"));
    }

    #[test]
    fn skips_malformed_and_unsupported_entries_with_warnings_and_enforces_dos_limits() {
        let input = json!({
            "proxies": [
                "not-an-object",
                { "name": "no-type" },
                { "name": "unknown", "type": "carrier-pigeon" },
                { "name": "snell-v3", "type": "snell", "server": "1.2.3.4", "port": 443, "psk": "k", "version": 3 },
                { "name": "ovpn-tap", "type": "openvpn", "server": "1.2.3.4", "dev": "tap" },
                { "name": "hy2-many", "type": "hysteria2", "server": "1.2.3.4", "port": 443, "password": "pw", "ports": vec!["443"; 1025].join(",") },
                { "name": "hy2-bad-obfs", "type": "hysteria2", "server": "1.2.3.4", "port": 443, "password": "pw", "obfs": "custom" },
                { "name": "ss-bad-uot", "type": "ss", "server": "1.2.3.4", "port": 443, "cipher": "aes-256-gcm", "password": "pw", "udp-over-tcp-version": 3 },
                { "name": "ss-bad-stls", "type": "ss", "server": "1.2.3.4", "port": 443, "cipher": "aes-256-gcm", "password": "pw", "plugin": "shadow-tls", "plugin-opts": { "version": 4 } },
                { "name": "kcp-bad-hdr", "type": "vmess", "server": "1.2.3.4", "port": 443, "uuid": "u", "alterId": 0, "cipher": "auto", "network": "kcp", "mkcp-opts": { "header": "nope" } },
                { "name": "xhttp-dl-stream-one", "type": "vless", "server": "1.2.3.4", "port": 443, "uuid": "u", "network": "xhttp", "xhttp-opts": { "mode": "stream-one", "download-settings": { "server": "dl.example" } } },
                { "name": "xhttp-conflict-reuse", "type": "vless", "server": "1.2.3.4", "port": 443, "uuid": "u", "network": "xhttp", "xhttp-opts": { "reuse-settings": { "max-connections": 2, "max-concurrency": 4 } } },
                { "name": "wg-no-ip", "type": "wireguard", "private-key": "k", "public-key": "p" },
                { "name": "mieru-both", "type": "mieru", "server": "1.2.3.4", "port": 1000, "port-range": "2000-2001", "transport": "tcp", "username": "u", "password": "p" },
                { "name": "masque-host", "type": "masque", "server": "host.example", "port": 443, "private-key": "k", "ip": "172.16.0.2" },
                { "name": "valid-direct", "type": "direct" }
            ]
        });

        let (ir, warnings) = parse_clash(&input.to_string());
        assert_eq!(ir.nodes.len(), 1);
        assert_eq!(ir.nodes[0].tag, "valid-direct");
        assert_eq!(warnings.len(), 15, "warnings={warnings:?}");

        let empty_doc = parse_clash("proxies: null\n").0;
        assert_eq!(empty_doc.nodes, Vec::<IrNode>::new());

        let non_array = parse_input("proxies: bad\n", "bad.yaml", Some(Format::Clash)).unwrap_err();
        assert!(matches!(non_array, TranspileError::Field(_)));

        let cyclic =
            parse_input("a: &loop\n  b: *loop\n", "bomb.yaml", Some(Format::Clash)).unwrap_err();
        assert!(matches!(cyclic, TranspileError::Yaml(_)));
    }

    #[test]
    fn emit_warns_and_skips_unsupported_ir_variants_and_fields() {
        let mut send_through_node = IrNode::new("direct-st", IrProtocol::Direct);
        send_through_node.dial = DialOptions {
            send_through: Some("10.0.0.5".to_owned()),
            ..DialOptions::default()
        };
        let doc = IrDocument {
            nodes: vec![
                send_through_node,
                IrNode::new(
                    "snell-v5",
                    IrProtocol::Snell(SnellProxy {
                        server: "1.2.3.4".to_owned(),
                        port: 443,
                        version: 5,
                        psk: "psk".to_owned(),
                        reuse: None,
                        obfs_mode: None,
                        obfs_host: None,
                        obfs_password: None,
                        obfs_version: None,
                    }),
                ),
                IrNode::new(
                    "ss-orphan",
                    IrProtocol::Shadowsocks(ShadowsocksProxy {
                        server: None,
                        port: None,
                        cipher: "aes-256-gcm".to_owned(),
                        password: "pw".to_owned(),
                        plugin: None,
                        udp_over_tcp: None,
                        multiplex: None,
                    }),
                ),
                IrNode::new(
                    "ss-unknown-plugin",
                    IrProtocol::Shadowsocks(ShadowsocksProxy {
                        server: Some("1.2.3.4".to_owned()),
                        port: Some(8388),
                        cipher: "aes-256-gcm".to_owned(),
                        password: "pw".to_owned(),
                        plugin: Some(Sip003Plugin {
                            name: "custom-plugin".to_owned(),
                            mode: None,
                            host: None,
                            path: None,
                            tls: None,
                            mux: None,
                            extra: BTreeMap::new(),
                        }),
                        udp_over_tcp: None,
                        multiplex: None,
                    }),
                ),
                IrNode::new(
                    "ovpn-tap",
                    IrProtocol::OpenVpn(Box::new(OpenVpnProxy {
                        server: "vpn.example".to_owned(),
                        port: 1194,
                        dev: Some("tap".to_owned()),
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
            ],
        };

        let out = emit_document(
            &doc,
            Format::Clash,
            &EmitOptions {
                clash_json: true,
                ..EmitOptions::default()
            },
        )
        .unwrap();
        let val: Value = serde_json::from_str(&out.content).unwrap();
        assert_eq!(val["proxies"].as_array().unwrap().len(), 1);
        assert_eq!(val["proxies"][0]["name"], json!("direct-st"));
        assert_eq!(out.warnings.len(), 5, "warnings={:?}", out.warnings);
    }

    #[test]
    fn awg_zero_and_empty_options_are_dropped() {
        let input = json!({
            "proxies": [
                {
                    "name": "wg-plain",
                    "type": "wireguard",
                    "private-key": "priv",
                    "ip": "10.0.0.2",
                    "server": "1.2.3.4",
                    "port": 51820,
                    "public-key": "pub",
                    "amnezia-wg-option": {
                        "jc": 0,
                        "h1": 0,
                        "i1": "",
                        "random-trailers": false
                    }
                }
            ]
        });
        let (ir, warnings) = parse_clash(&input.to_string());
        assert_eq!(warnings, Vec::<String>::new());
        let IrProtocol::WireGuard(wg) = &ir.nodes[0].protocol else {
            panic!("expected wireguard");
        };
        assert_eq!(wg.awg, None::<AmneziaWgOptions>);
    }

    #[test]
    fn naive_round_trips_clash_yaml_and_json_with_headers_ca_ech_and_uot() {
        let ca_pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
        let yaml = r#"proxies:
  - name: naive-crlf
    type: naive
    server: naive.example.com
    port: 443
    proto: quic
    username: "00123"
    password: "456"
    sni: sni.example.com
    ca: |
      -----BEGIN CERTIFICATE-----
      MIIB
      -----END CERTIFICATE-----
    ech-opts:
      enable: true
      config: AEX+DQ==
      query-server-name: ech.example.com
    insecure-concurrency: 2
    extra-headers: "X-One: 1\r\nX-Two: two"
    idle-timeout: 30
    tunnel-timeout: 15
    congestion-controller: bbr2
    udp: true
    udp-over-tcp: true
    udp-over-tcp-version: 2
  - name: naive-map
    type: naive
    server: map.example.com
    port: 8080
    protocol: http
    extra-headers:
      X-Arr:
        - 001
        - b
"#;
        let (ir, parse_warnings, emitted_yaml, emitted_json) = round_trip_yaml_and_json(yaml);
        assert_eq!(parse_warnings, Vec::<String>::new());
        assert_eq!(ir.nodes.len(), 2);

        let IrProtocol::Naive(quic) = &ir.nodes[0].protocol else {
            panic!("expected naive");
        };
        assert_eq!(quic.network, NaiveNetwork::Quic);
        assert_eq!(quic.username.as_deref(), Some("00123"));
        assert_eq!(quic.password.as_deref(), Some("456"));
        assert_eq!(quic.insecure_concurrency, Some(2));
        assert_eq!(
            quic.extra_headers,
            vec![
                ("X-One".to_owned(), "1".to_owned()),
                ("X-Two".to_owned(), "two".to_owned()),
            ]
        );
        assert_eq!(quic.udp_over_tcp, Some(UdpOverTcp { version: Some(2) }));
        assert_eq!(quic.idle_timeout_secs, Some(30));
        assert_eq!(quic.tunnel_timeout_secs, Some(15));
        assert_eq!(quic.quic_congestion_control.as_deref(), Some("bbr2"));
        assert_eq!(quic.tls.ca_certificate_pem, ir::split_pem_lines(ca_pem));
        assert!(quic.tls.ech.is_some());

        let emitted_json_val: Value = serde_json::from_str(&emitted_json).unwrap();
        assert_eq!(
            emitted_json_val["proxies"][0]["extra-headers"],
            json!("X-One: 1\r\nX-Two: two")
        );
        assert_eq!(
            emitted_json_val["proxies"][1]["extra-headers"],
            json!("X-Arr: 001\r\nX-Arr: b")
        );
        assert!(emitted_yaml.contains("type: naive"));
    }

    #[test]
    fn naive_parse_rejects_bad_headers_and_tls_constraints() {
        let sha = "7ea15b96ce1e4d4c76cbf48ee86ea7cca09653be4e982c054c56da347b0b9738";
        let bad_input = json!({
            "proxies": [
                { "name": "insecure-naive", "type": "naive", "server": "n.example.com", "port": 443, "skip-cert-verify": true },
                { "name": "alpn-naive", "type": "naive", "server": "n.example.com", "port": 443, "alpn": ["h2"] },
                { "name": "utls-naive", "type": "naive", "server": "n.example.com", "port": 443, "client-fingerprint": "chrome" },
                { "name": "reality-naive", "type": "naive", "server": "n.example.com", "port": 443, "reality-opts": { "public-key": "pk" } },
                { "name": "pin-naive", "type": "naive", "server": "n.example.com", "port": 443, "fingerprint": sha },
                { "name": "bad-fp-naive", "type": "naive", "server": "n.example.com", "port": 443, "fingerprint": "not-hex" },
                { "name": "mtls-naive", "type": "naive", "server": "n.example.com", "port": 443, "certificate": "CERT", "private-key": "KEY" },
                { "name": "half-mtls-naive", "type": "naive", "server": "n.example.com", "port": 443, "certificate": "CERT" },
                { "name": "http-ca", "type": "naive", "server": "n.example.com", "port": 80, "protocol": "http", "ca": "CERT" },
                { "name": "http-sni", "type": "naive", "server": "n.example.com", "port": 80, "protocol": "http", "sni": "s.example.com" },
                { "name": "http-ech", "type": "naive", "server": "n.example.com", "port": 80, "protocol": "http", "ech-opts": { "enable": true, "config": "AEX+DQ==" } },
                { "name": "crlf-smuggle", "type": "naive", "server": "n.example.com", "port": 443, "extra-headers": "X-A: 1\r\n\r\nX-B: 2" },
                { "name": "bare-cr", "type": "naive", "server": "n.example.com", "port": 443, "extra-headers": "X-A: 1\rX-B: 2" },
                { "name": "nul-header", "type": "naive", "server": "n.example.com", "port": 443, "extra-headers": { "X-A": "ok\u{0000}bad" } },
                { "name": "bad-hdr-colon", "type": "naive", "server": "n.example.com", "port": 443, "extra-headers": { "Bad:Name": "v" } },
                { "name": "bad-hdr-space", "type": "naive", "server": "n.example.com", "port": 443, "extra-headers": { "Bad Name": "v" } },
                { "name": "ok-naive", "type": "naive", "server": "n.example.com", "port": 443 }
            ]
        });
        let (ir, warnings) = parse_clash(&bad_input.to_string());
        assert_eq!(ir.nodes.len(), 1);
        assert_eq!(ir.nodes[0].tag, "ok-naive");
        assert_eq!(warnings.len(), 16, "warnings={warnings:?}");
    }

    fn naive_node(
        tag: &str,
        network: NaiveNetwork,
        tls: TlsOptions,
        extra_headers: Vec<(String, String)>,
    ) -> IrNode {
        IrNode::new(
            tag,
            IrProtocol::Naive(NaiveProxy {
                server: "n.example.com".to_owned(),
                port: 443,
                username: None,
                password: None,
                network,
                insecure_concurrency: None,
                extra_headers,
                udp_over_tcp: None,
                quic_congestion_control: None,
                stream_receive_window: None,
                quic_session_receive_window: None,
                idle_timeout_secs: None,
                tunnel_timeout_secs: None,
                tls,
            }),
        )
    }

    #[test]
    fn naive_emit_skips_incompatible_tls_constraints_and_header_injection() {
        let enabled = TlsOptions {
            enabled: true,
            ..TlsOptions::default()
        };
        let doc = IrDocument {
            nodes: vec![
                naive_node(
                    "insecure",
                    NaiveNetwork::Https,
                    TlsOptions {
                        insecure: true,
                        ..enabled.clone()
                    },
                    Vec::new(),
                ),
                naive_node(
                    "alpn",
                    NaiveNetwork::Https,
                    TlsOptions {
                        alpn: vec!["h2".to_owned()],
                        ..enabled.clone()
                    },
                    Vec::new(),
                ),
                naive_node(
                    "utls",
                    NaiveNetwork::Https,
                    TlsOptions {
                        utls_fingerprint: Some("chrome".to_owned()),
                        ..enabled.clone()
                    },
                    Vec::new(),
                ),
                naive_node(
                    "pin",
                    NaiveNetwork::Https,
                    TlsOptions {
                        pinned_cert_sha256: vec![[7_u8; 32]],
                        ..enabled.clone()
                    },
                    Vec::new(),
                ),
                naive_node(
                    "hdr-inject",
                    NaiveNetwork::Https,
                    enabled,
                    vec![("X-Bad".to_owned(), "a\r\nb".to_owned())],
                ),
            ],
        };
        let emitted = emit_document(
            &doc,
            Format::Clash,
            &EmitOptions {
                clash_json: true,
                ..EmitOptions::default()
            },
        )
        .unwrap();
        let val: Value = serde_json::from_str(&emitted.content).unwrap();
        assert_eq!(val["proxies"].as_array().unwrap().len(), 0);
        assert_eq!(emitted.warnings.len(), 5, "warnings={:?}", emitted.warnings);
    }

    #[test]
    fn naive_emit_skips_http_carrying_tls_fields() {
        let plain = TlsOptions::default();
        let ech = Some(ir::EchOptions {
            config_base64: Some("AEX+DQ==".to_owned()),
            query_server_name: None,
        });
        let doc = IrDocument {
            nodes: vec![
                naive_node(
                    "http-tls",
                    NaiveNetwork::Http,
                    TlsOptions {
                        enabled: true,
                        ..plain.clone()
                    },
                    Vec::new(),
                ),
                naive_node(
                    "http-sni",
                    NaiveNetwork::Http,
                    TlsOptions {
                        server_name: Some("s.example.com".to_owned()),
                        ..plain.clone()
                    },
                    Vec::new(),
                ),
                naive_node(
                    "http-ech",
                    NaiveNetwork::Http,
                    TlsOptions {
                        ech,
                        ..plain.clone()
                    },
                    Vec::new(),
                ),
                naive_node(
                    "http-ca",
                    NaiveNetwork::Http,
                    TlsOptions {
                        ca_certificate_pem: vec!["CERT".to_owned()],
                        ..plain
                    },
                    Vec::new(),
                ),
            ],
        };
        let emitted = emit_document(
            &doc,
            Format::Clash,
            &EmitOptions {
                clash_json: true,
                ..EmitOptions::default()
            },
        )
        .unwrap();
        let val: Value = serde_json::from_str(&emitted.content).unwrap();
        assert_eq!(val["proxies"].as_array().unwrap().len(), 0);
        assert_eq!(emitted.warnings.len(), 4, "warnings={:?}", emitted.warnings);
    }
}
