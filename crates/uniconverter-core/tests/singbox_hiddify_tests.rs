//! Integration tests for strict upstream sing-box and standalone Hiddify codecs.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use serde_json::{Value, json};
    use uniconverter_core::ir::{
        AmneziaWgOptions, AnyTlsProxy, BrutalSpeed, ClientTlsIdentity, EchOptions, GrpcTransport,
        H2Transport, Http1Transport, HttpProxy, HttpUpgradeTransport, Hysteria2Proxy,
        HysteriaProxy, IpStrategy, IrDocument, IrNode, IrProtocol, MasqueProxy, MieruProxy,
        MkcpHeader, MkcpTransport, MultiplexOptions, MuxProtocol, NaiveNetwork, NaiveProxy,
        OpenVpnControlWrap, OpenVpnControlWrapType, OpenVpnProxy, PortRange, RangeOrInt,
        RealityOptions, ShadowQuicProxy, ShadowTlsProxy, ShadowsocksProxy, Sip003Plugin,
        SnellProxy, Socks5Proxy, SshProxy, SudokuHttpMask, SudokuProxy, TailscaleProxy, TlsOptions,
        Transport, TrojanProxy, TrustTunnelProxy, TuicProxy, UdpOverTcp, VlessProxy, VmessProxy,
        WireGuardPeer, WireGuardProxy, WsTransport, XhttpDownloadSettings, XhttpMode,
        XhttpReuseSettings, XhttpTransport, parse_sha256_hex,
    };
    use uniconverter_core::{EmitOptions, Format, emit_document, parse_input};

    const FIXTURE_SINGBOX: &str = include_str!("fixtures/sing-box.json");
    const SAMPLE_SHA256_HEX: &str =
        "7EA15B96CE1E4D4C76CBF48EE86EA7CCA09653BE4E982C054C56DA347B0B9738";

    fn full_tls() -> TlsOptions {
        TlsOptions {
            enabled: true,
            server_name: Some("sni.example.com".to_owned()),
            insecure: true,
            alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
            pinned_cert_sha256: vec![parse_sha256_hex(SAMPLE_SHA256_HEX).unwrap()],
            client_identity: Some(ClientTlsIdentity {
                certificate_pem: vec![
                    "-----BEGIN CERTIFICATE-----".to_owned(),
                    "cert-line".to_owned(),
                    "-----END CERTIFICATE-----".to_owned(),
                ],
                private_key_pem: vec![
                    "-----BEGIN PRIVATE KEY-----".to_owned(),
                    "key-line".to_owned(),
                    "-----END PRIVATE KEY-----".to_owned(),
                ],
            }),
            ca_certificate_pem: vec![
                "-----BEGIN CERTIFICATE-----".to_owned(),
                "ca-line".to_owned(),
                "-----END CERTIFICATE-----".to_owned(),
            ],
            utls_fingerprint: Some("chrome".to_owned()),
            reality: Some(RealityOptions {
                public_key: "pub-key".to_owned(),
                short_id: Some("01ab".to_owned()),
                spider_x: None,
            }),
            ech: Some(EchOptions {
                config_base64: Some("AEX+DQ==".to_owned()),
                query_server_name: Some("ech.example.com".to_owned()),
            }),
        }
    }

    const fn full_mux() -> MultiplexOptions {
        MultiplexOptions {
            protocol: Some(MuxProtocol::Yamux),
            max_connections: Some(4),
            min_streams: Some(8),
            max_streams: Some(16),
            padding: Some(true),
            brutal: Some(BrutalSpeed {
                up_mbps: 50,
                down_mbps: 100,
            }),
            concurrency: None,
            xudp_concurrency: None,
            xudp_proxy_udp443: None,
        }
    }

    fn simple_tls(server_name: &str) -> TlsOptions {
        TlsOptions {
            enabled: true,
            server_name: Some(server_name.to_owned()),
            ..TlsOptions::default()
        }
    }

    fn push_basic_and_ss(nodes: &mut Vec<IrNode>) {
        let mut extra = BTreeMap::new();
        extra.insert("custom".to_owned(), "a;b=c".to_owned());

        let mut ss_chain = IrNode::new(
            "ss-chained",
            IrProtocol::Shadowsocks(ShadowsocksProxy {
                server: None,
                port: None,
                cipher: "2022-blake3-aes-128-gcm".to_owned(),
                password: "ss-key".to_owned(),
                plugin: None,
                udp_over_tcp: Some(UdpOverTcp { version: Some(2) }),
                multiplex: Some(full_mux()),
            }),
        );
        ss_chain.dial.detour = Some("stls-shell".to_owned());
        ss_chain.dial.udp_enabled = Some(false);

        nodes.extend([
            IrNode::new("direct-1", IrProtocol::Direct),
            IrNode::new("block-1", IrProtocol::Block),
            IrNode::new(
                "http-1",
                IrProtocol::Http(HttpProxy {
                    server: "http.example.com".to_owned(),
                    port: 8080,
                    username: Some("user".to_owned()),
                    password: Some("pass".to_owned()),
                    tls: Some(simple_tls("http.example.com")),
                }),
            ),
            IrNode::new(
                "socks-1",
                IrProtocol::Socks5(Socks5Proxy {
                    server: "socks.example.com".to_owned(),
                    port: 1080,
                    username: Some("u".to_owned()),
                    password: Some("p".to_owned()),
                    tls: None,
                }),
            ),
            IrNode::new(
                "ss-plugin",
                IrProtocol::Shadowsocks(ShadowsocksProxy {
                    server: Some("ss.example.com".to_owned()),
                    port: Some(8388),
                    cipher: "aes-256-gcm".to_owned(),
                    password: "pw".to_owned(),
                    plugin: Some(Sip003Plugin {
                        name: "v2ray-plugin".to_owned(),
                        mode: Some("websocket".to_owned()),
                        host: Some("cdn.example.com".to_owned()),
                        path: Some("/ws".to_owned()),
                        tls: Some(true),
                        mux: Some(false),
                        extra,
                    }),
                    udp_over_tcp: Some(UdpOverTcp { version: Some(1) }),
                    multiplex: None,
                }),
            ),
            ss_chain,
            IrNode::new(
                "stls-shell",
                IrProtocol::ShadowTls(ShadowTlsProxy {
                    server: "stls.example.com".to_owned(),
                    port: 443,
                    version: 3,
                    password: Some("stls-pw".to_owned()),
                    tls: TlsOptions {
                        enabled: true,
                        server_name: Some("microsoft.com".to_owned()),
                        utls_fingerprint: Some("chrome".to_owned()),
                        ..TlsOptions::default()
                    },
                }),
            ),
        ]);
    }

    fn push_vmess_and_vless(nodes: &mut Vec<IrNode>) {
        let mut http_headers = BTreeMap::new();
        http_headers.insert("X-Http".to_owned(), vec!["val".to_owned()]);
        let mut ws_headers = BTreeMap::new();
        ws_headers.insert("Host".to_owned(), "ws.example.com".to_owned());

        nodes.extend([
            IrNode::new(
                "vmess-http",
                IrProtocol::Vmess(Box::new(VmessProxy {
                    server: "vm.example.com".to_owned(),
                    port: 443,
                    uuid: "b831381d-678a-4521-a398-a97113b03679".to_owned(),
                    alter_id: 0,
                    cipher: "auto".to_owned(),
                    global_padding: Some(true),
                    authenticated_length: Some(true),
                    packet_encoding: Some("xudp".to_owned()),
                    transport: Some(Transport::RawHttp(Http1Transport {
                        method: Some("PUT".to_owned()),
                        paths: vec!["/api".to_owned()],
                        headers: http_headers,
                    })),
                    tls: Some(full_tls()),
                    multiplex: Some(full_mux()),
                })),
            ),
            IrNode::new(
                "vless-ws",
                IrProtocol::Vless(Box::new(VlessProxy {
                    server: "vl.example.com".to_owned(),
                    port: 443,
                    uuid: "b831381d-678a-4521-a398-a97113b03679".to_owned(),
                    flow: Some("xtls-rprx-vision".to_owned()),
                    encryption: None,
                    packet_encoding: Some("xudp".to_owned()),
                    client_version: None,
                    transport: Some(Transport::Ws(WsTransport {
                        path: Some("/ws".to_owned()),
                        headers: ws_headers,
                        max_early_data: Some(2048),
                        early_data_header_name: Some("Sec-WebSocket-Protocol".to_owned()),
                    })),
                    tls: Some(simple_tls("vl.example.com")),
                    multiplex: None,
                })),
            ),
            IrNode::new(
                "vless-h2",
                IrProtocol::Vless(Box::new(VlessProxy {
                    server: "h2.example.com".to_owned(),
                    port: 443,
                    uuid: "b831381d-678a-4521-a398-a97113b03679".to_owned(),
                    flow: None,
                    encryption: None,
                    packet_encoding: None,
                    client_version: None,
                    transport: Some(Transport::H2(H2Transport {
                        hosts: vec!["h2.example.com".to_owned()],
                        path: Some("/h2".to_owned()),
                    })),
                    tls: None,
                    multiplex: None,
                })),
            ),
        ]);
    }

    fn push_trojan_nodes(nodes: &mut Vec<IrNode>) {
        let mut up_headers = BTreeMap::new();
        up_headers.insert("Host".to_owned(), "up.example.com".to_owned());

        nodes.extend([
            IrNode::new(
                "trojan-up",
                IrProtocol::Trojan(Box::new(TrojanProxy {
                    server: "tr.example.com".to_owned(),
                    port: 443,
                    password: "tpw".to_owned(),
                    transport: Some(Transport::HttpUpgrade(HttpUpgradeTransport {
                        path: Some("/up".to_owned()),
                        headers: up_headers,
                        fast_open: None,
                    })),
                    tls: Some(TlsOptions {
                        enabled: true,
                        ..TlsOptions::default()
                    }),
                    multiplex: None,
                })),
            ),
            IrNode::new(
                "trojan-grpc",
                IrProtocol::Trojan(Box::new(TrojanProxy {
                    server: "grpc.example.com".to_owned(),
                    port: 443,
                    password: "tpw".to_owned(),
                    transport: Some(Transport::Grpc(GrpcTransport {
                        service_name: Some("svc".to_owned()),
                        authority: None,
                        multi_mode: None,
                    })),
                    tls: Some(TlsOptions {
                        enabled: true,
                        ..TlsOptions::default()
                    }),
                    multiplex: None,
                })),
            ),
        ]);
    }

    fn push_quic_nodes(nodes: &mut Vec<IrNode>) {
        let mut tuic_uos = IrNode::new(
            "tuic-uos",
            IrProtocol::Tuic(TuicProxy {
                server: "tuic.example.com".to_owned(),
                port: 8443,
                uuid: "b831381d-678a-4521-a398-a97113b03679".to_owned(),
                password: Some("pw".to_owned()),
                heartbeat_ms: Some(10_000),
                zero_rtt_handshake: Some(true),
                udp_relay_mode: Some("quic".to_owned()),
                congestion_control: Some("bbr".to_owned()),
                udp_over_stream: Some(true),
                tls: TlsOptions {
                    enabled: true,
                    alpn: vec!["h3".to_owned()],
                    ..TlsOptions::default()
                },
            }),
        );
        tuic_uos.dial.ip_version = Some(IpStrategy::Ipv6Only);

        nodes.extend([
            IrNode::new(
                "hy1",
                IrProtocol::Hysteria(HysteriaProxy {
                    server: "hy1.example.com".to_owned(),
                    port: 443,
                    protocol: Some("udp".to_owned()),
                    up: "50 Mbps".to_owned(),
                    down: "100 Mbps".to_owned(),
                    obfs: Some("ob".to_owned()),
                    auth_str: Some("auth".to_owned()),
                    tls: TlsOptions {
                        enabled: true,
                        ..TlsOptions::default()
                    },
                }),
            ),
            IrNode::new(
                "hy2",
                IrProtocol::Hysteria2(Hysteria2Proxy {
                    server: "hy2.example.com".to_owned(),
                    port: 443,
                    server_ports: vec![
                        PortRange {
                            start: 20_000,
                            end: 20_050,
                        },
                        PortRange {
                            start: 30_000,
                            end: 30_000,
                        },
                    ],
                    hop_interval: Some("30s".to_owned()),
                    up_mbps: Some(50),
                    down_mbps: Some(150),
                    password: "hy2pw".to_owned(),
                    obfs_salamander_password: Some("salamander".to_owned()),
                    tls: TlsOptions {
                        enabled: true,
                        ..TlsOptions::default()
                    },
                }),
            ),
            tuic_uos,
        ]);
    }

    fn push_misc_nodes(nodes: &mut Vec<IrNode>) {
        let mut anytls = IrNode::new(
            "anytls-1",
            IrProtocol::AnyTls(AnyTlsProxy {
                server: "any.example.com".to_owned(),
                port: 443,
                password: "secret".to_owned(),
                idle_session_check_interval: Some(Duration::from_secs(30)),
                idle_session_timeout: Some(Duration::from_millis(1500)),
                min_idle_session: Some(2),
                tls: simple_tls("any.example.com"),
            }),
        );
        anytls.dial.bind_interface = Some("en0".to_owned());
        anytls.dial.routing_mark = Some(255);
        anytls.dial.tcp_fast_open = Some(true);
        anytls.dial.tcp_multi_path = Some(true);
        anytls.dial.ip_version = Some(IpStrategy::PreferIpv4);

        nodes.extend([
            anytls,
            IrNode::new(
                "ssh-1",
                IrProtocol::Ssh(SshProxy {
                    server: "ssh.example.com".to_owned(),
                    port: 22,
                    username: "root".to_owned(),
                    password: None,
                    private_key: Some("PRIVKEY".to_owned()),
                    private_key_passphrase: Some("pass".to_owned()),
                    host_key: vec!["ssh-ed25519 AAAA".to_owned()],
                    host_key_algorithms: vec!["ssh-ed25519".to_owned()],
                }),
            ),
            IrNode::new(
                "snell-1",
                IrProtocol::Snell(SnellProxy {
                    server: "snell.example.com".to_owned(),
                    port: 9000,
                    version: 4,
                    psk: "psk123".to_owned(),
                    reuse: Some(true),
                    obfs_mode: Some("http".to_owned()),
                    obfs_host: Some("bing.com".to_owned()),
                    obfs_password: None,
                    obfs_version: None,
                }),
            ),
        ]);
    }

    fn push_upstream_endpoints(nodes: &mut Vec<IrNode>) {
        nodes.extend([
            IrNode::new(
                "wg-1",
                IrProtocol::WireGuard(Box::new(WireGuardProxy {
                    address_cidr: vec!["10.0.0.2/32".to_owned(), "fd00::2/128".to_owned()],
                    private_key: "wg-priv".to_owned(),
                    mtu: Some(1280),
                    peers: vec![WireGuardPeer {
                        server: Some("198.51.100.1".to_owned()),
                        port: Some(51_820),
                        public_key: "wg-pub".to_owned(),
                        preshared_key: Some("wg-psk".to_owned()),
                        allowed_ips: vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
                        persistent_keepalive_interval: Some(25),
                        reserved: Some(vec![1, 2, 3]),
                    }],
                    awg: None,
                })),
            ),
            IrNode::new(
                "ts-1",
                IrProtocol::Tailscale(TailscaleProxy {
                    auth_key: Some("tskey".to_owned()),
                    control_url: Some("https://headscale.example.com".to_owned()),
                    state_directory: Some("/var/lib/ts".to_owned()),
                    ephemeral: Some(true),
                    hostname: Some("node1".to_owned()),
                    accept_routes: Some(true),
                    exit_node: Some("exit1".to_owned()),
                    exit_node_allow_lan_access: Some(true),
                }),
            ),
            IrNode::new(
                "ovpn-1",
                IrProtocol::OpenVpn(Box::new(OpenVpnProxy {
                    server: "vpn.example.com".to_owned(),
                    port: 1194,
                    dev: None,
                    proto: Some("udp".to_owned()),
                    username: Some("vpnuser".to_owned()),
                    password: Some("vpnpass".to_owned()),
                    ca_pem: vec!["CA-LINE".to_owned()],
                    client_certificate_pem: vec!["CERT-LINE".to_owned()],
                    client_key_pem: vec!["KEY-LINE".to_owned()],
                    control_wrap: Some(OpenVpnControlWrap {
                        wrap_type: OpenVpnControlWrapType::TlsAuth,
                        key_pem: vec!["TA-LINE".to_owned()],
                        direction: Some("client".to_owned()),
                    }),
                    data_ciphers: vec!["AES-256-GCM".to_owned()],
                    data_ciphers_fallback: Some("AES-128-CBC".to_owned()),
                    auth: Some("SHA256".to_owned()),
                    compression_lzo: Some("no".to_owned()),
                    mtu: Some(1500),
                    ping_interval: Some(Duration::from_secs(10)),
                    ping_restart: Some(Duration::from_secs(60)),
                    handshake_window: Some(Duration::from_secs(30)),
                })),
            ),
        ]);
    }

    fn upstream_doc() -> IrDocument {
        let mut nodes = Vec::new();
        push_basic_and_ss(&mut nodes);
        push_vmess_and_vless(&mut nodes);
        push_trojan_nodes(&mut nodes);
        push_quic_nodes(&mut nodes);
        push_misc_nodes(&mut nodes);
        push_upstream_endpoints(&mut nodes);
        IrDocument { nodes }
    }

    fn hiddify_vless_xhttp() -> IrNode {
        let mut xhttp_headers = BTreeMap::new();
        xhttp_headers.insert("X-Main".to_owned(), "1".to_owned());
        let mut dl_headers = BTreeMap::new();
        dl_headers.insert("X-Dl".to_owned(), "2".to_owned());

        IrNode::new(
            "vl-xhttp",
            IrProtocol::Vless(Box::new(VlessProxy {
                server: "up.example.com".to_owned(),
                port: 443,
                uuid: "b831381d-678a-4521-a398-a97113b03679".to_owned(),
                flow: None,
                encryption: Some("mlkem768x25519plus.native.0rtt.key".to_owned()),
                packet_encoding: Some("xudp".to_owned()),
                client_version: None,
                transport: Some(Transport::Xhttp(Box::new(XhttpTransport {
                    mode: Some(XhttpMode::PacketUp),
                    path: Some("/xhttp".to_owned()),
                    host: Some("up.example.com".to_owned()),
                    headers: xhttp_headers,
                    no_grpc_header: Some(true),
                    x_padding_bytes: Some(RangeOrInt::Range("100-1000".to_owned())),
                    x_padding_obfs_mode: Some(true),
                    x_padding_key: Some("pad".to_owned()),
                    x_padding_header: Some("X-Pad".to_owned()),
                    x_padding_placement: Some("queryInHeader".to_owned()),
                    x_padding_method: Some("tokenish".to_owned()),
                    uplink_http_method: Some("POST".to_owned()),
                    session_placement: Some("path".to_owned()),
                    session_key: Some("sid".to_owned()),
                    seq_placement: Some("query".to_owned()),
                    seq_key: Some("seq".to_owned()),
                    uplink_data_placement: Some("body".to_owned()),
                    uplink_data_key: Some("data".to_owned()),
                    uplink_chunk_size: Some(4096),
                    sc_max_each_post_bytes: Some(RangeOrInt::Int(1_000_000)),
                    sc_min_posts_interval_ms: Some(RangeOrInt::Range("10-30".to_owned())),
                    reuse_settings: Some(XhttpReuseSettings {
                        max_concurrency: Some(RangeOrInt::Range("16-32".to_owned())),
                        max_connections: None,
                        c_max_reuse_times: Some(RangeOrInt::Int(0)),
                        h_max_request_times: Some(RangeOrInt::Range("600-900".to_owned())),
                        h_max_reusable_secs: Some(RangeOrInt::Range("1800-3000".to_owned())),
                        h_keep_alive_period: Some(45),
                    }),
                    download_settings: Some(XhttpDownloadSettings {
                        server: Some("dl.example.com".to_owned()),
                        port: Some(8443),
                        host: Some("dl.example.com".to_owned()),
                        path: Some("/dl".to_owned()),
                        headers: dl_headers,
                        reuse_settings: Some(XhttpReuseSettings {
                            max_connections: Some(RangeOrInt::Int(4)),
                            ..XhttpReuseSettings::default()
                        }),
                        tls: Some(simple_tls("dl.example.com")),
                    }),
                }))),
                tls: Some(simple_tls("up.example.com")),
                multiplex: None,
            })),
        )
    }

    fn hiddify_kcp_and_awg() -> Vec<IrNode> {
        vec![
            IrNode::new(
                "vm-kcp",
                IrProtocol::Vmess(Box::new(VmessProxy {
                    server: "kcp.example.com".to_owned(),
                    port: 9999,
                    uuid: "b831381d-678a-4521-a398-a97113b03679".to_owned(),
                    alter_id: 0,
                    cipher: "auto".to_owned(),
                    global_padding: None,
                    authenticated_length: None,
                    packet_encoding: None,
                    transport: Some(Transport::Mkcp(MkcpTransport {
                        mtu: Some(1350),
                        tti: Some(20),
                        uplink_capacity: Some(12),
                        downlink_capacity: Some(100),
                        congestion: None,
                        read_buffer: None,
                        write_buffer: Some(4096),
                        seed: Some("my-seed".to_owned()),
                        header: Some(MkcpHeader::WechatVideo),
                    })),
                    tls: None,
                    multiplex: None,
                })),
            ),
            IrNode::new(
                "awg-1",
                IrProtocol::WireGuard(Box::new(WireGuardProxy {
                    address_cidr: vec!["10.8.0.2/32".to_owned()],
                    private_key: "awg-priv".to_owned(),
                    mtu: Some(1280),
                    peers: vec![WireGuardPeer {
                        server: Some("198.51.100.2".to_owned()),
                        port: Some(51_820),
                        public_key: "awg-pub".to_owned(),
                        preshared_key: Some("awg-psk".to_owned()),
                        allowed_ips: vec!["0.0.0.0/0".to_owned()],
                        persistent_keepalive_interval: Some(25),
                        reserved: Some(vec![7, 8, 9]),
                    }],
                    awg: Some(AmneziaWgOptions {
                        jc: Some(4),
                        jmin: Some(40),
                        jmax: Some(70),
                        s1: Some(15),
                        s2: Some(25),
                        s3: Some(30),
                        s4: Some(35),
                        h1: Some(RangeOrInt::Range("100-200".to_owned())),
                        h2: Some(RangeOrInt::Int(300)),
                        i1: Some("<b 0xc0ffee>".to_owned()),
                        header_protection_key: Some("hpk".to_owned()),
                        content_padding_addition: Some(RangeOrInt::Range("4-16".to_owned())),
                        rekey_after_time: Some(RangeOrInt::Int(120)),
                        random_trailers: Some(true),
                        disable_cookies: Some(true),
                        ..AmneziaWgOptions::default()
                    }),
                })),
            ),
        ]
    }

    fn hiddify_ext_outbounds() -> Vec<IrNode> {
        vec![
            IrNode::new(
                "mieru-1",
                IrProtocol::Mieru(MieruProxy {
                    server: "mieru.example.com".to_owned(),
                    port: None,
                    port_range: Some(PortRange {
                        start: 2000,
                        end: 2010,
                    }),
                    transport: "TCP".to_owned(),
                    username: "user".to_owned(),
                    password: "pass".to_owned(),
                    multiplexing: Some("MULTIPLEXING_HIGH".to_owned()),
                    handshake_mode: Some("HANDSHAKE_NO_WAIT".to_owned()),
                    traffic_pattern: None,
                }),
            ),
            IrNode::new(
                "sudoku-off",
                IrProtocol::Sudoku(Box::new(SudokuProxy {
                    server: "sdk.example.com".to_owned(),
                    port: 443,
                    key: "sdk-key".to_owned(),
                    aead_method: Some("chacha20-poly1305".to_owned()),
                    padding_min: Some(5),
                    padding_max: Some(20),
                    table_type: Some("prefer_ascii".to_owned()),
                    enable_pure_downlink: Some(false),
                    custom_table: Some("xpxvvpvv".to_owned()),
                    custom_tables: vec!["xpxvvpvv".to_owned()],
                    multiplex: Some("auto".to_owned()),
                    http_mask: Some(SudokuHttpMask {
                        enabled: false,
                        ..SudokuHttpMask::default()
                    }),
                    tls: None,
                })),
            ),
            IrNode::new(
                "shadowquic-1",
                IrProtocol::ShadowQuic(ShadowQuicProxy {
                    server: "sq.example.com".to_owned(),
                    port: 443,
                    username: "u".to_owned(),
                    password: "p".to_owned(),
                    server_name: Some("sq.example.com".to_owned()),
                    alpn: vec!["h3".to_owned()],
                    congestion_control: Some("new_reno".to_owned()),
                    udp_over_stream: Some(true),
                    zero_rtt_handshake: Some(true),
                }),
            ),
            IrNode::new(
                "trusttunnel-1",
                IrProtocol::TrustTunnel(TrustTunnelProxy {
                    server: "tt.example.com".to_owned(),
                    port: 443,
                    username: "u".to_owned(),
                    password: "p".to_owned(),
                    health_check: Some(true),
                    quic: Some(true),
                    quic_congestion_control: Some("bbr".to_owned()),
                    tls: simple_tls("tt.example.com"),
                }),
            ),
            IrNode::new(
                "masque-h2",
                IrProtocol::Masque(MasqueProxy {
                    server: "2001:db8::1".to_owned(),
                    port: 443,
                    private_key: "mq-priv".to_owned(),
                    public_key: Some("mq-pub".to_owned()),
                    ipv4: Some("172.16.0.2".to_owned()),
                    ipv6: Some("fd00::2".to_owned()),
                    uri: None,
                    server_name: Some("engage.cloudflareclient.com".to_owned()),
                    mtu: Some(1280),
                    insecure: true,
                    network: Some("h2".to_owned()),
                }),
            ),
            IrNode::new(
                "masque-h3",
                IrProtocol::Masque(MasqueProxy {
                    server: "162.159.192.1".to_owned(),
                    port: 2408,
                    private_key: "mq-priv".to_owned(),
                    public_key: None,
                    ipv4: Some("172.16.0.2".to_owned()),
                    ipv6: None,
                    uri: None,
                    server_name: None,
                    mtu: None,
                    insecure: false,
                    network: Some("h3".to_owned()),
                }),
            ),
        ]
    }

    fn hiddify_doc() -> IrDocument {
        let mut nodes = vec![hiddify_vless_xhttp()];
        nodes.extend(hiddify_kcp_and_awg());
        nodes.extend(hiddify_ext_outbounds());
        IrDocument { nodes }
    }

    fn assert_hiddify_parsed(nodes: &[IrNode]) {
        let xhttp_node = nodes.iter().find(|n| n.tag == "vl-xhttp").unwrap();
        let IrProtocol::Vless(vless) = &xhttp_node.protocol else {
            panic!("expected vless");
        };
        assert_eq!(
            vless.encryption.as_deref(),
            Some("mlkem768x25519plus.native.0rtt.key")
        );
        let Some(Transport::Xhttp(xhttp)) = &vless.transport else {
            panic!("expected xhttp transport");
        };
        assert_eq!(xhttp.mode, Some(XhttpMode::PacketUp));
        let dl = xhttp.download_settings.as_ref().unwrap();
        assert_eq!(dl.server.as_deref(), Some("dl.example.com"));
        assert_eq!(dl.port, Some(8443));
        assert_eq!(dl.headers.get("X-Dl").map(String::as_str), Some("2"));
        assert_eq!(
            dl.reuse_settings.as_ref().unwrap().max_connections,
            Some(RangeOrInt::Int(4))
        );

        let kcp_node = nodes.iter().find(|n| n.tag == "vm-kcp").unwrap();
        let IrProtocol::Vmess(kcp_vm) = &kcp_node.protocol else {
            panic!("expected vmess");
        };
        let Some(Transport::Mkcp(kcp)) = &kcp_vm.transport else {
            panic!("expected mkcp");
        };
        assert_eq!(kcp.seed.as_deref(), Some("my-seed"));
        assert_eq!(kcp.header, Some(MkcpHeader::WechatVideo));
        assert_eq!(kcp.write_buffer, Some(4096));

        let awg_node = nodes.iter().find(|n| n.tag == "awg-1").unwrap();
        let IrProtocol::WireGuard(wg) = &awg_node.protocol else {
            panic!("expected awg");
        };
        assert_eq!(wg.peers[0].preshared_key.as_deref(), Some("awg-psk"));
        let awg = wg.awg.as_ref().unwrap();
        assert_eq!(awg.jc, Some(4));
        assert_eq!(awg.h1, Some(RangeOrInt::Range("100-200".to_owned())));
        assert_eq!(awg.h2, Some(RangeOrInt::Range("300".to_owned())));
        assert_eq!(awg.random_trailers, Some(true));
        assert_eq!(awg.disable_cookies, Some(true));

        let mq_node = nodes.iter().find(|n| n.tag == "masque-h2").unwrap();
        let IrProtocol::Masque(mq) = &mq_node.protocol else {
            panic!("expected masque");
        };
        assert_eq!(mq.server, "2001:db8::1");
        assert_eq!(mq.port, 443);
        assert_eq!(mq.network.as_deref(), Some("h2"));
        assert!(mq.insecure);
    }

    #[test]
    fn parses_reference_singbox_fixture_and_skips_groups() {
        let parsed = parse_input(FIXTURE_SINGBOX, "sing-box.json", Some(Format::SingBox)).unwrap();
        assert_eq!(parsed.warnings, Vec::<String>::new());
        assert_eq!(parsed.document.nodes.len(), 2);
        assert_eq!(parsed.document.nodes[0].tag, "test-ss");
        assert_eq!(parsed.document.nodes[1].tag, "test-vmess");

        let emitted =
            emit_document(&parsed.document, Format::SingBox, &EmitOptions::default()).unwrap();
        assert_eq!(emitted.warnings, Vec::<String>::new());
        let json: Value = serde_json::from_str(&emitted.content).unwrap();
        assert!(json.get("endpoints").is_none());
        assert_eq!(json["outbounds"].as_array().unwrap().len(), 2);
    }

    fn assert_upstream_parsed(nodes: &[IrNode]) {
        let stls = nodes.iter().find(|n| n.tag == "stls-shell").unwrap();
        assert!(stls.auxiliary);

        let parsed_anytls = nodes.iter().find(|n| n.tag == "anytls-1").unwrap();
        assert_eq!(parsed_anytls.dial.tcp_fast_open, None);
        assert_eq!(parsed_anytls.dial.ip_version, Some(IpStrategy::PreferIpv4));

        let parsed_ss = nodes.iter().find(|n| n.tag == "ss-plugin").unwrap();
        if let IrProtocol::Shadowsocks(ss) = &parsed_ss.protocol {
            assert_eq!(
                ss.plugin
                    .as_ref()
                    .unwrap()
                    .extra
                    .get("custom")
                    .map(String::as_str),
                Some("a;b=c")
            );
        } else {
            panic!("expected shadowsocks");
        }

        let parsed_tuic = nodes.iter().find(|n| n.tag == "tuic-uos").unwrap();
        if let IrProtocol::Tuic(tuic) = &parsed_tuic.protocol {
            assert_eq!(tuic.udp_over_stream, Some(true));
            assert_eq!(tuic.udp_relay_mode, None);
            assert_eq!(tuic.heartbeat_ms, Some(10_000));
        } else {
            panic!("expected tuic");
        }

        let parsed_vm = nodes.iter().find(|n| n.tag == "vmess-http").unwrap();
        if let IrProtocol::Vmess(vm) = &parsed_vm.protocol {
            assert_eq!(vm.tls, Some(full_tls()));
            assert_eq!(vm.multiplex, Some(full_mux()));
        } else {
            panic!("expected vmess");
        }

        let parsed_ovpn = nodes.iter().find(|n| n.tag == "ovpn-1").unwrap();
        if let IrProtocol::OpenVpn(ovpn) = &parsed_ovpn.protocol {
            assert_eq!(ovpn.ping_interval, Some(Duration::from_secs(10)));
            assert_eq!(
                ovpn.control_wrap.as_ref().unwrap().direction.as_deref(),
                Some("client")
            );
        } else {
            panic!("expected openvpn");
        }
    }

    #[test]
    fn upstream_singbox_round_trips_all_protocols_and_marks_shadowtls() {
        let options = EmitOptions {
            domain_resolver_tag: Some("dns-remote".to_owned()),
            ..EmitOptions::default()
        };
        let emitted = emit_document(&upstream_doc(), Format::SingBox, &options).unwrap();
        assert_eq!(emitted.warnings, Vec::<String>::new());

        let wire: Value = serde_json::from_str(&emitted.content).unwrap();
        let outbounds = wire["outbounds"].as_array().unwrap();
        let endpoints = wire["endpoints"].as_array().unwrap();
        assert_eq!(outbounds.len(), 18);
        assert_eq!(endpoints.len(), 3);

        let anytls_json = outbounds.iter().find(|v| v["tag"] == "anytls-1").unwrap();
        assert!(anytls_json.get("tcp_fast_open").is_none());
        assert_eq!(
            anytls_json["domain_resolver"],
            json!({ "server": "dns-remote", "strategy": "prefer_ipv4" })
        );
        assert_eq!(anytls_json["idle_session_timeout"], "1.5s");

        let tuic_json = outbounds.iter().find(|v| v["tag"] == "tuic-uos").unwrap();
        assert_eq!(tuic_json["udp_over_stream"], true);
        assert!(tuic_json.get("udp_relay_mode").is_none());
        assert_eq!(tuic_json["heartbeat"], "10s");
        assert_eq!(
            tuic_json["domain_resolver"],
            json!({ "server": "dns-remote", "strategy": "ipv6_only" })
        );

        let wg_json = endpoints.iter().find(|v| v["tag"] == "wg-1").unwrap();
        assert_eq!(wg_json["type"], "wireguard");
        assert_eq!(wg_json["peers"][0]["pre_shared_key"], "wg-psk");
        assert!(wg_json["peers"][0].get("preshared_key").is_none());

        let parsed = parse_input(&emitted.content, "out.json", Some(Format::SingBox)).unwrap();
        assert_eq!(parsed.warnings, Vec::<String>::new());
        assert_upstream_parsed(&parsed.document.nodes);
    }

    #[test]
    fn upstream_singbox_rejects_every_hiddify_only_feature_with_warnings() {
        let hiddify_json = r#"{
          "outbounds": [
            { "type": "dns", "tag": "dns-out" },
            { "type": "mieru", "tag": "m1", "server": "a.example", "portBindings": [{"protocol":"TCP","port":443}], "username": "u", "password": "p" },
            { "type": "sudoku", "tag": "s1", "server": "a.example", "server_port": 443, "key": "k" },
            { "type": "shadowquic", "tag": "sq1", "server": "a.example", "server_port": 443, "username": "u", "password": "p" },
            { "type": "trusttunnel", "tag": "tt1", "server": "a.example", "server_port": 443, "username": "u", "password": "p", "tls": {"enabled":true} },
            { "type": "masque", "tag": "mq1", "vhttp": "h3", "device": {"private_key":"pk","ipv4":"172.16.0.2","endpoint_v4":"162.159.192.1:443"} },
            { "type": "vless", "tag": "vl-enc", "server": "a.example", "server_port": 443, "uuid": "u", "encryption": "mlkem768x25519plus.native.0rtt.abc" },
            { "type": "vless", "tag": "vl-xhttp", "server": "a.example", "server_port": 443, "uuid": "u", "transport": {"type":"xhttp","mode":"packet-up"} },
            { "type": "vmess", "tag": "vm-kcp", "server": "a.example", "server_port": 443, "uuid": "u", "security": "auto", "transport": {"type":"kcp"}, "finalmask": {"udp":[{"type":"mkcp-legacy"}]} },
            { "type": "vmess", "tag": "vm-fm", "server": "a.example", "server_port": 443, "uuid": "u", "security": "auto", "finalmask": {"udp":[{"type":"mkcp-legacy"}]} },
            { "type": "direct", "tag": "ok-direct" }
          ],
          "endpoints": [
            { "type": "awg", "tag": "awg1", "address": ["10.0.0.2/32"], "private_key": "pk", "awg": {"jc":4}, "peers": [{"public_key":"pub","allowed_ips":["0.0.0.0/0"]}] },
            { "type": "wireguard", "tag": "wg-awg", "address": ["10.0.0.2/32"], "private_key": "pk", "awg": {"jc":4}, "peers": [{"public_key":"pub","allowed_ips":["0.0.0.0/0"]}] }
          ]
        }"#;

        let parsed = parse_input(hiddify_json, "h.json", Some(Format::SingBox)).unwrap();
        assert_eq!(parsed.document.nodes.len(), 1);
        assert_eq!(parsed.document.nodes[0].tag, "ok-direct");
        assert_eq!(parsed.warnings.len(), 11, "warnings={:?}", parsed.warnings);

        let emitted =
            emit_document(&hiddify_doc(), Format::SingBox, &EmitOptions::default()).unwrap();
        let wire: Value = serde_json::from_str(&emitted.content).unwrap();
        assert_eq!(wire["outbounds"].as_array().unwrap().len(), 0);
        assert!(wire.get("endpoints").is_none());
        assert_eq!(emitted.warnings.len(), 9, "warnings={:?}", emitted.warnings);
    }

    #[test]
    fn hiddify_round_trips_all_extensions_and_preserves_wire_quirks() {
        let emitted =
            emit_document(&hiddify_doc(), Format::Hiddify, &EmitOptions::default()).unwrap();
        assert_eq!(emitted.warnings, Vec::<String>::new());

        let wire: Value = serde_json::from_str(&emitted.content).unwrap();
        let outbounds = wire["outbounds"].as_array().unwrap();
        let endpoints = wire["endpoints"].as_array().unwrap();
        assert_eq!(outbounds.len(), 8);
        assert_eq!(endpoints.len(), 1);

        let kcp_json = outbounds.iter().find(|v| v["tag"] == "vm-kcp").unwrap();
        assert_eq!(kcp_json["transport"]["max_sending_window"], 4096);
        assert_eq!(
            kcp_json["finalmask"]["udp"],
            json!([
                { "type": "mkcp-legacy", "settings": { "value": "my-seed" } },
                { "type": "mkcp-legacy", "settings": { "header": "wechat" } },
            ])
        );

        let awg_json = &endpoints[0];
        assert_eq!(awg_json["type"], "awg");
        assert_eq!(awg_json["peers"][0]["preshared_key"], "awg-psk");
        assert!(awg_json["peers"][0].get("pre_shared_key").is_none());
        assert_eq!(awg_json["awg"]["h2"], "300");

        let sudoku_json = outbounds.iter().find(|v| v["tag"] == "sudoku-off").unwrap();
        assert_eq!(sudoku_json["http_mask"], json!({ "enabled": false }));

        let mq_h2 = outbounds.iter().find(|v| v["tag"] == "masque-h2").unwrap();
        assert_eq!(mq_h2["vhttp"], "h2");
        assert_eq!(mq_h2["use_ipv6"], true);
        assert_eq!(mq_h2["device"]["endpoint_v6"], "[2001:db8::1]:443");
        assert_eq!(mq_h2["device"]["endpoint_h2_v6"], "[2001:db8::1]:443");
        assert_eq!(mq_h2["tls"], json!({ "insecure": true }));

        let mq_h3 = outbounds.iter().find(|v| v["tag"] == "masque-h3").unwrap();
        assert_eq!(mq_h3["vhttp"], "h3");
        assert_eq!(mq_h3["device"]["endpoint_v4"], "162.159.192.1:2408");
        assert!(mq_h3["device"].get("endpoint_h2_v4").is_none());

        let parsed = parse_input(&emitted.content, "hiddify.json", Some(Format::Hiddify)).unwrap();
        assert_eq!(parsed.warnings, Vec::<String>::new());
        assert_eq!(parsed.document.nodes.len(), 9);
        assert_hiddify_parsed(&parsed.document.nodes);
    }

    #[test]
    fn skips_malformed_and_unsupported_entries_with_warnings() {
        let bad_json = r#"{
          "outbounds": [
            "not-an-object",
            { "type": "socks", "tag": "socks-tls", "server": "a.example", "server_port": 1080, "tls": {"enabled":true} },
            { "type": "tuic", "tag": "tuic-bad", "server": "a.example", "server_port": 443, "uuid": "u", "udp_over_stream": true, "udp_relay_mode": "quic" },
            { "type": "snell", "tag": "snell-v3", "server": "a.example", "server_port": 443, "version": 3, "psk": "p" },
            { "type": "vmess", "tag": "vm-bad-pin", "server": "a.example", "server_port": 443, "uuid": "u", "security": "auto", "tls": {"enabled":true,"certificate_sha256":["not-a-digest"]} },
            { "type": "vmess", "tag": "vm-half-mtls", "server": "a.example", "server_port": 443, "uuid": "u", "security": "auto", "tls": {"enabled":true,"client_certificate":["CERT"]} },
            { "type": "vless", "tag": "xhttp-bad", "server": "a.example", "server_port": 443, "uuid": "u", "transport": {"type":"xhttp","mode":"stream-one","download":{"server":"dl.example","server_port":443}} },
            { "type": "vmess", "tag": "kcp-tcp-mask", "server": "a.example", "server_port": 443, "uuid": "u", "security": "auto", "transport": {"type":"kcp"}, "finalmask": {"tcp":[{"type":"mkcp-legacy"}]} },
            { "type": "direct", "tag": "good" }
          ]
        }"#;

        let parsed = parse_input(bad_json, "bad.json", Some(Format::Hiddify)).unwrap();
        assert_eq!(parsed.document.nodes.len(), 1);
        assert_eq!(parsed.document.nodes[0].tag, "good");
        assert_eq!(parsed.warnings.len(), 8, "warnings={:?}", parsed.warnings);
    }

    #[test]
    fn hiddify_xhttp_download_preserves_plaintext_when_download_tls_is_none() {
        let doc = IrDocument {
            nodes: vec![IrNode::new(
                "vl-plain-dl",
                IrProtocol::Vless(Box::new(VlessProxy {
                    server: "up.example.com".to_owned(),
                    port: 443,
                    uuid: "b831381d-678a-4521-a398-a97113b03679".to_owned(),
                    flow: None,
                    encryption: None,
                    packet_encoding: None,
                    client_version: None,
                    transport: Some(Transport::Xhttp(Box::new(XhttpTransport {
                        mode: Some(XhttpMode::PacketUp),
                        path: Some("/xhttp".to_owned()),
                        download_settings: Some(XhttpDownloadSettings {
                            server: Some("dl.example.com".to_owned()),
                            port: Some(80),
                            tls: None,
                            ..XhttpDownloadSettings::default()
                        }),
                        ..XhttpTransport::default()
                    }))),
                    tls: Some(simple_tls("up.example.com")),
                    multiplex: None,
                })),
            )],
        };

        let emitted = emit_document(&doc, Format::Hiddify, &EmitOptions::default()).unwrap();
        assert_eq!(emitted.warnings, Vec::<String>::new());
        let wire: Value = serde_json::from_str(&emitted.content).unwrap();
        let dl_json = &wire["outbounds"][0]["transport"]["download"];
        assert!(dl_json.get("tls").is_none());

        let parsed = parse_input(&emitted.content, "plain-dl.json", Some(Format::Hiddify)).unwrap();
        assert_eq!(parsed.warnings, Vec::<String>::new());
        let IrProtocol::Vless(vless) = &parsed.document.nodes[0].protocol else {
            panic!("expected vless");
        };
        let Some(Transport::Xhttp(xhttp)) = &vless.transport else {
            panic!("expected xhttp");
        };
        assert_eq!(xhttp.download_settings.as_ref().unwrap().tls, None);
    }

    #[test]
    fn singbox_and_hiddify_round_trip_naive_with_cronet_constraints() {
        let input = json!({
            "outbounds": [
                {
                    "type": "naive",
                    "tag": "naive-full",
                    "server": "naive.example.com",
                    "server_port": 443,
                    "username": "alice",
                    "password": "secret",
                    "insecure_concurrency": 3,
                    "extra_headers": {
                        "X-One": "one",
                        "X-Multi": ["a", "b"]
                    },
                    "stream_receive_window": "128KB",
                    "udp_over_tcp": { "enabled": true, "version": 2 },
                    "quic": true,
                    "quic_congestion_control": "bbr2",
                    "quic_session_receive_window": 262_144,
                    "tls": {
                        "enabled": true,
                        "server_name": "sni.example.com",
                        "certificate": ["-----BEGIN CERTIFICATE-----", "MIIB", "-----END CERTIFICATE-----"],
                        "ech": { "enabled": true, "config": ["-----BEGIN ECH CONFIGS-----", "AEX+DQ==", "-----END ECH CONFIGS-----"] }
                    }
                },
                {
                    "type": "naive",
                    "tag": "naive-bool-uot",
                    "server": "uot.example.com",
                    "server_port": 443,
                    "udp_over_tcp": true,
                    "tls": { "enabled": true }
                }
            ]
        });

        for format in [Format::SingBox, Format::Hiddify] {
            let parsed = parse_input(&input.to_string(), "naive.json", Some(format)).unwrap();
            assert_eq!(parsed.warnings, Vec::<String>::new());
            assert_eq!(parsed.document.nodes.len(), 2);
            let emitted = emit_document(&parsed.document, format, &EmitOptions::default()).unwrap();
            assert_eq!(emitted.warnings, Vec::<String>::new());
            let wire: Value = serde_json::from_str(&emitted.content).unwrap();
            assert_eq!(wire["outbounds"][0]["extra_headers"]["X-One"], json!("one"));
            assert_eq!(
                wire["outbounds"][0]["extra_headers"]["X-Multi"],
                json!(["a", "b"])
            );
            assert_eq!(
                wire["outbounds"][1]["udp_over_tcp"],
                json!({ "enabled": true })
            );
            let reparsed = parse_input(&emitted.content, "re.json", Some(format)).unwrap();
            assert_eq!(reparsed.warnings, Vec::<String>::new());
            assert_eq!(reparsed.document, parsed.document);
        }
    }

    #[test]
    fn singbox_rejects_naive_cronet_violations_and_skips_http_emit() {
        let bad_input = json!({
            "outbounds": [
                { "type": "naive", "tag": "no-tls", "server": "n.example.com", "server_port": 443, "tls": { "enabled": false } },
                { "type": "naive", "tag": "insecure", "server": "n.example.com", "server_port": 443, "tls": { "enabled": true, "insecure": true } },
                { "type": "naive", "tag": "alpn", "server": "n.example.com", "server_port": 443, "tls": { "enabled": true, "alpn": ["h2"] } },
                { "type": "naive", "tag": "utls", "server": "n.example.com", "server_port": 443, "tls": { "enabled": true, "utls": { "enabled": true, "fingerprint": "chrome" } } },
                { "type": "naive", "tag": "reality", "server": "n.example.com", "server_port": 443, "tls": { "enabled": true, "reality": { "enabled": true, "public_key": "pk" } } },
                { "type": "naive", "tag": "bad-hdr", "server": "n.example.com", "server_port": 443, "extra_headers": { "X-Bad": "a\nb" }, "tls": { "enabled": true } },
                { "type": "naive", "tag": "bad-cc", "server": "n.example.com", "server_port": 443, "quic_congestion_control": "invalid", "tls": { "enabled": true } }
            ]
        });
        let bad_parsed =
            parse_input(&bad_input.to_string(), "bad.json", Some(Format::SingBox)).unwrap();
        assert_eq!(bad_parsed.document.nodes, Vec::<IrNode>::new());
        assert_eq!(
            bad_parsed.warnings.len(),
            7,
            "warnings={:?}",
            bad_parsed.warnings
        );

        let http_node = IrNode::new(
            "naive-http",
            IrProtocol::Naive(NaiveProxy {
                server: "h.example.com".to_owned(),
                port: 80,
                username: None,
                password: None,
                network: NaiveNetwork::Http,
                insecure_concurrency: None,
                extra_headers: Vec::new(),
                udp_over_tcp: None,
                quic_congestion_control: None,
                stream_receive_window: None,
                quic_session_receive_window: None,
                idle_timeout_secs: None,
                tunnel_timeout_secs: None,
                tls: TlsOptions::default(),
            }),
        );
        let http_emitted = emit_document(
            &IrDocument {
                nodes: vec![http_node],
            },
            Format::SingBox,
            &EmitOptions::default(),
        )
        .unwrap();
        let http_wire: Value = serde_json::from_str(&http_emitted.content).unwrap();
        assert_eq!(http_wire["outbounds"].as_array().unwrap().len(), 0);
        assert_eq!(http_emitted.warnings.len(), 1);
    }
}
