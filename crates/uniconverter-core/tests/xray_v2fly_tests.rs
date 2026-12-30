//! Integration tests for Xray (v4/v26) and V2Fly v5 (`JSONv5`) dialect codecs.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};
    use uniconverter_core::ir::{
        AmneziaWgOptions, AnyTlsProxy, ClientTlsIdentity, EchOptions, H2Transport, Hysteria2Proxy,
        HysteriaProxy, IpStrategy, IrDocument, IrNode, IrProtocol, MieruProxy, NaiveNetwork,
        NaiveProxy, OpenVpnProxy, RangeOrInt, RealityOptions, ShadowQuicProxy, ShadowTlsProxy,
        ShadowsocksProxy, Sip003Plugin, SnellProxy, SshProxy, SudokuProxy, TailscaleProxy,
        TlsOptions, Transport, TrojanProxy, TrustTunnelProxy, TuicProxy, VlessProxy, VmessProxy,
        WireGuardPeer, WireGuardProxy, WsTransport, XhttpDownloadSettings, XhttpMode,
        XhttpTransport, format_sha256_base64, format_sha256_hex, parse_sha256_hex,
    };
    use uniconverter_core::{EmitOptions, Format, emit_document, parse_input, transpile};

    const PIN_HEX: &str = "7ea15b96ce1e4d4c76cbf48ee86ea7cca09653be4e982c054c56da347b0b9738";

    fn pin_digest() -> [u8; 32] {
        parse_sha256_hex(PIN_HEX).unwrap()
    }

    fn pin_base64() -> String {
        format_sha256_base64(&pin_digest())
    }

    fn sample_tls() -> TlsOptions {
        TlsOptions {
            enabled: true,
            server_name: Some("cdn.example.com".to_owned()),
            insecure: true,
            alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
            utls_fingerprint: Some("chrome".to_owned()),
            ca_certificate_pem: vec![
                "-----BEGIN CERTIFICATE-----".to_owned(),
                "CA_LINE".to_owned(),
                "-----END CERTIFICATE-----".to_owned(),
            ],
            client_identity: Some(ClientTlsIdentity {
                certificate_pem: vec![
                    "-----BEGIN CERTIFICATE-----".to_owned(),
                    "CLIENT_CERT".to_owned(),
                    "-----END CERTIFICATE-----".to_owned(),
                ],
                private_key_pem: vec![
                    "-----BEGIN PRIVATE KEY-----".to_owned(),
                    "CLIENT_KEY".to_owned(),
                    "-----END PRIVATE KEY-----".to_owned(),
                ],
            }),
            ..TlsOptions::default()
        }
    }

    fn parse_json_value(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    fn assert_no_warnings(warnings: &[String]) {
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    }

    fn xray_v4_stream_outbounds(pin_b64: &str) -> Vec<Value> {
        vec![
            json!({ "tag": "lb", "protocol": "loopback" }),
            json!({ "tag": "dns-out", "protocol": "dns" }),
            json!("not-an-object"),
            json!({ "tag": "unknown", "protocol": "madeup" }),
            xray_v4_vless_reality(),
            xray_v4_vmess_http(pin_b64),
            json!({
                "tag": "trojan-ws",
                "protocol": "trojan",
                "settings": {
                    "servers": [{ "address": "trojan.example.com", "port": 443, "password": "pw" }]
                },
                "streamSettings": {
                    "network": "websocket",
                    "wsSettings": {
                        "path": "/ws",
                        "host": "ws.example.com",
                        "headers": { "X-Test": "1" }
                    },
                    "security": "tls",
                    "tlsSettings": { "serverName": "trojan.example.com" }
                }
            }),
        ]
    }

    fn xray_v4_vless_reality() -> Value {
        json!({
            "tag": "vless-reality",
            "protocol": "vless",
            "sendThrough": "192.0.2.10",
            "proxySettings": { "tag": "front" },
            "settings": {
                "vnext": [{
                    "address": "vless.example.com",
                    "port": 443,
                    "users": [{
                        "id": "11111111-1111-1111-1111-111111111111",
                        "flow": "xtls-rprx-vision",
                        "encryption": "mlkem768x25519plus.native.0rtt.abc"
                    }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "serverName": "real.example.com",
                    "fingerprint": "firefox",
                    "publicKey": "pub-key-base64url",
                    "shortId": "0123abcd",
                    "spiderX": "/assets"
                },
                "sockopt": {
                    "interface": "eth0",
                    "mark": 255,
                    "tcpFastOpen": true,
                    "tcpMptcp": false,
                    "domainStrategy": "UseIPv4v6"
                }
            },
            "mux": {
                "enabled": true,
                "concurrency": 8,
                "xudpConcurrency": 16,
                "xudpProxyUDP443": "reject"
            }
        })
    }

    fn xray_v4_vmess_http(pin_b64: &str) -> Value {
        json!({
            "tag": "vmess-http",
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": "vmess.example.com",
                    "port": 8443,
                    "users": [{
                        "id": "22222222-2222-2222-2222-222222222222",
                        "alterId": 2,
                        "security": "aes-128-gcm",
                        "experiments": "AuthenticatedLength"
                    }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "tcpSettings": {
                    "header": {
                        "type": "http",
                        "request": {
                            "method": "GET",
                            "path": ["/one", "/two"],
                            "headers": {
                                "Host": ["a.example.com", "b.example.com"],
                                "User-Agent": "CustomUA"
                            }
                        }
                    }
                },
                "security": "tls",
                "tlsSettings": {
                    "serverName": "vmess-sni.example.com",
                    "allowInsecure": true,
                    "alpn": ["h2", "http/1.1"],
                    "fingerprint": "chrome",
                    "pinnedPeerCertificateChainSha256": [pin_b64],
                    "echConfigList": "AEX+DQ==",
                    "certificates": [
                        { "usage": "verify", "certificate": ["-----BEGIN CERTIFICATE-----", "CA", "-----END CERTIFICATE-----"] },
                        { "certificate": ["CERT"], "key": ["KEY"] }
                    ]
                }
            }
        })
    }

    fn xray_v4_other_outbounds() -> Vec<Value> {
        vec![
            json!({
                "tag": "ss-2022",
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{
                        "address": "ss.example.com",
                        "port": 8388,
                        "method": "2022-blake3-aes-128-gcm",
                        "password": "secret",
                        "uot": true,
                        "UoTVersion": 2
                    }]
                }
            }),
            json!({
                "tag": "socks-out",
                "protocol": "socks",
                "settings": {
                    "servers": [{
                        "address": "socks.example.com",
                        "port": 1080,
                        "users": [{ "user": "alice", "pass": "bob" }]
                    }]
                }
            }),
            json!({
                "tag": "http-out",
                "protocol": "http",
                "settings": {
                    "servers": [{
                        "address": "http.example.com",
                        "port": 8080,
                        "users": [{ "user": "u", "pass": "p" }]
                    }]
                },
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": { "serverName": "http.example.com" }
                }
            }),
            json!({
                "tag": "hy2-out",
                "protocol": "hysteria",
                "settings": { "version": 2, "address": "hy2.example.com", "port": 443 },
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": { "serverName": "hy2.example.com", "alpn": ["h3"] },
                    "hysteriaSettings": { "version": 2, "auth": "hy2-pass" },
                    "finalmask": {
                        "udp": [{ "type": "salamander", "settings": { "password": "salamander-pw" } }]
                    }
                }
            }),
            json!({
                "tag": "wg-out",
                "protocol": "wireguard",
                "settings": {
                    "secretKey": "priv-key",
                    "address": ["10.0.0.2/32", "fd00::2/128"],
                    "mtu": 1420,
                    "reserved": [1, 2, 3],
                    "keepAlive": 25,
                    "peers": [{
                        "publicKey": "peer-pub",
                        "preSharedKey": "psk",
                        "allowedIPs": ["0.0.0.0/0", "::/0"],
                        "endpoint": "[2001:db8::1]:51820"
                    }]
                }
            }),
            json!({
                "tag": "masque-out",
                "protocol": "masque",
                "settings": { "address": "engage.cloudflareclient.com", "port": 443 },
                "streamSettings": {
                    "network": "masque",
                    "security": "tls",
                    "tlsSettings": { "serverName": "consumer-masque.cloudflareclient.com", "alpn": ["h3"], "allowInsecure": true },
                    "masqueSettings": {
                        "host": "consumer-masque.cloudflareclient.com",
                        "uri": "/connect-ip",
                        "mtu": 1280,
                        "network": "h3",
                        "warp": {
                            "privateKey": "warp-priv",
                            "publicKey": "warp-pub",
                            "address": ["172.16.0.2/32", "2606:4700::2/128"]
                        }
                    }
                }
            }),
            json!({ "tag": "direct", "protocol": "freedom", "settings": { "domainStrategy": "UseIPv4" } }),
            json!({ "tag": "block", "protocol": "blackhole" }),
        ]
    }

    fn xray_xhttp_node() -> Value {
        parse_json_value(&format!(
            r#"{{
                "tag": "xhttp-node",
                "protocol": "vless",
                "settings": {{
                    "address": "up.example.com",
                    "port": 443,
                    "id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                    "encryption": "none"
                }},
                "streamSettings": {{
                    "method": "splithttp",
                    "security": "tls",
                    "tlsSettings": {{
                        "serverName": "up.example.com",
                        "pinnedPeerCertSha256": "  {PIN_HEX}  "
                    }},
                    "xhttpSettings": {{
                        "mode": "stream-up",
                        "host": "up.example.com",
                        "path": "/xhttp",
                        "extra": {{
                            "headers": {{ "X-Up": "yes" }},
                            "noGRPCHeader": true,
                            "xPaddingBytes": "100-1000",
                            "xPaddingObfsMode": true,
                            "xPaddingKey": "x_padding",
                            "xPaddingHeader": "X-Pad",
                            "xPaddingPlacement": "queryInHeader",
                            "xPaddingMethod": "tokenish",
                            "uplinkHTTPMethod": "PUT",
                            "sessionPlacement": "path",
                            "sessionKey": "sid",
                            "seqPlacement": "query",
                            "seqKey": "seq",
                            "uplinkDataPlacement": "body",
                            "uplinkDataKey": "data",
                            "uplinkChunkSize": 4096,
                            "scMaxEachPostBytes": 1000000,
                            "scMinPostsIntervalMs": "10-50",
                            "xmux": {{
                                "maxConcurrency": "16-32",
                                "maxConnections": 0,
                                "cMaxReuseTimes": 64,
                                "hMaxRequestTimes": "600-900",
                                "hMaxReusableSecs": "1800-3000",
                                "hKeepAlivePeriod": 15
                            }},
                            "downloadSettings": {{
                                "address": "down.example.com",
                                "port": 8443,
                                "method": "xhttp",
                                "security": "reality",
                                "realitySettings": {{
                                    "serverName": "dl.example.com",
                                    "publicKey": "dl-pub",
                                    "shortId": "00ff",
                                    "fingerprint": "safari"
                                }},
                                "xhttpSettings": {{
                                    "host": "down.example.com",
                                    "path": "/dl",
                                    "extra": {{
                                        "headers": {{ "X-Down": "ok" }},
                                        "xmux": {{ "maxConnections": 4 }}
                                    }}
                                }}
                            }}
                        }}
                    }}
                }}
            }}"#
        ))
    }

    fn xray_unsupported_nodes(tls: TlsOptions) -> Vec<IrNode> {
        let mut nodes = xray_unsupported_core(&tls);
        nodes.extend(xray_unsupported_extra(tls));
        nodes.extend(xray_unsupported_combos());
        nodes
    }

    fn xray_unsupported_core(tls: &TlsOptions) -> Vec<IrNode> {
        vec![
            IrNode::new(
                "stls",
                IrProtocol::ShadowTls(ShadowTlsProxy {
                    server: "a".to_owned(),
                    port: 443,
                    version: 3,
                    password: None,
                    tls: tls.clone(),
                }),
            ),
            IrNode::new(
                "tuic",
                IrProtocol::Tuic(TuicProxy {
                    server: "a".to_owned(),
                    port: 443,
                    uuid: "u".to_owned(),
                    password: None,
                    heartbeat_ms: None,
                    zero_rtt_handshake: None,
                    udp_relay_mode: None,
                    congestion_control: None,
                    udp_over_stream: None,
                    tls: tls.clone(),
                }),
            ),
            IrNode::new(
                "hy1",
                IrProtocol::Hysteria(HysteriaProxy {
                    server: "a".to_owned(),
                    port: 443,
                    protocol: None,
                    up: "10".to_owned(),
                    down: "10".to_owned(),
                    obfs: None,
                    auth_str: None,
                    tls: tls.clone(),
                }),
            ),
            IrNode::new(
                "anytls",
                IrProtocol::AnyTls(AnyTlsProxy {
                    server: "a".to_owned(),
                    port: 443,
                    password: "p".to_owned(),
                    idle_session_check_interval: None,
                    idle_session_timeout: None,
                    min_idle_session: None,
                    tls: tls.clone(),
                }),
            ),
            IrNode::new(
                "ssh",
                IrProtocol::Ssh(SshProxy {
                    server: "a".to_owned(),
                    port: 22,
                    username: "root".to_owned(),
                    password: None,
                    private_key: None,
                    private_key_passphrase: None,
                    host_key: Vec::new(),
                    host_key_algorithms: Vec::new(),
                }),
            ),
            IrNode::new(
                "snell",
                IrProtocol::Snell(SnellProxy {
                    server: "a".to_owned(),
                    port: 443,
                    version: 4,
                    psk: "k".to_owned(),
                    reuse: None,
                    obfs_mode: None,
                    obfs_host: None,
                    obfs_password: None,
                    obfs_version: None,
                }),
            ),
            IrNode::new("ts", IrProtocol::Tailscale(TailscaleProxy::default())),
        ]
    }

    fn xray_unsupported_extra(tls: TlsOptions) -> Vec<IrNode> {
        vec![
            IrNode::new(
                "ovpn",
                IrProtocol::OpenVpn(Box::new(OpenVpnProxy {
                    server: "a".to_owned(),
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
                "mieru",
                IrProtocol::Mieru(MieruProxy {
                    server: "a".to_owned(),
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
                    server: "a".to_owned(),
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
                    server: "a".to_owned(),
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
                    server: "a".to_owned(),
                    port: 443,
                    username: "u".to_owned(),
                    password: "p".to_owned(),
                    health_check: None,
                    quic: None,
                    quic_congestion_control: None,
                    tls,
                }),
            ),
        ]
    }

    fn vless_stub(tag: &str, transport: Option<Transport>, tls: Option<TlsOptions>) -> IrNode {
        IrNode::new(
            tag,
            IrProtocol::Vless(Box::new(VlessProxy {
                server: "a".to_owned(),
                port: 443,
                uuid: "u".to_owned(),
                flow: None,
                encryption: None,
                packet_encoding: None,
                client_version: None,
                transport,
                tls,
                multiplex: None,
            })),
        )
    }

    fn xray_unsupported_combos() -> Vec<IrNode> {
        vec![
            vless_stub(
                "h2-vless",
                Some(Transport::H2(H2Transport::default())),
                None,
            ),
            IrNode::new(
                "ss-plugin",
                IrProtocol::Shadowsocks(ShadowsocksProxy {
                    server: Some("a".to_owned()),
                    port: Some(443),
                    cipher: "aes-128-gcm".to_owned(),
                    password: "p".to_owned(),
                    plugin: Some(Sip003Plugin {
                        name: "obfs-local".to_owned(),
                        mode: Some("tls".to_owned()),
                        host: Some("example.com".to_owned()),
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
                "awg",
                IrProtocol::WireGuard(Box::new(WireGuardProxy {
                    address_cidr: vec!["10.0.0.2/32".to_owned()],
                    private_key: "k".to_owned(),
                    mtu: None,
                    peers: vec![WireGuardPeer {
                        server: Some("a".to_owned()),
                        port: Some(51820),
                        public_key: "pk".to_owned(),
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
            ),
            vless_stub(
                "stream-one-dl",
                Some(Transport::Xhttp(Box::new(XhttpTransport {
                    mode: Some(XhttpMode::StreamOne),
                    download_settings: Some(XhttpDownloadSettings {
                        server: Some("dl".to_owned()),
                        port: Some(443),
                        ..XhttpDownloadSettings::default()
                    }),
                    ..XhttpTransport::default()
                }))),
                None,
            ),
            vless_stub(
                "reality-ech",
                None,
                Some(TlsOptions {
                    enabled: true,
                    reality: Some(RealityOptions {
                        public_key: "pk".to_owned(),
                        short_id: None,
                        spider_x: None,
                    }),
                    ech: Some(EchOptions {
                        config_base64: Some("AEX+DQ==".to_owned()),
                        query_server_name: None,
                    }),
                    ..TlsOptions::default()
                }),
            ),
        ]
    }

    fn v2fly_sample_outbounds(pin_b64: &str) -> Vec<Value> {
        let mut items = vec![
            json!({ "tag": "lb", "protocol": "loopback" }),
            json!({ "tag": "dns", "protocol": "dns" }),
            json!({
                "metadata": { "TagName": "sub-vmess-ws" },
                "protocol": "vmess",
                "sendThrough": "198.51.100.1",
                "domainStrategy": "UseIP4",
                "proxySettings": { "tag": "dialer" },
                "settings": {
                    "address": "vmess.example.com",
                    "port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111"
                },
                "streamSettings": {
                    "transport": "ws",
                    "transportSettings": {
                        "path": "/ws",
                        "header": [
                            { "key": "Host", "value": "ws.example.com" },
                            { "key": "X-Custom", "value": "abc" }
                        ],
                        "maxEarlyData": 2048,
                        "earlyDataHeaderName": "Sec-WebSocket-Protocol"
                    },
                    "security": "utls",
                    "securitySettings": {
                        "imitate": "chrome_auto",
                        "tlsConfig": {
                            "serverName": "ws.example.com",
                            "nextProtocol": ["http/1.1"],
                            "pinnedPeerCertificateChainSha256": [pin_b64],
                            "allowInsecureIfPinnedPeerCertificate": true,
                            "certificate": [
                                { "usage": "AUTHORITY_VERIFY", "certificate": ["CA_LINE"] },
                                { "certificate": ["CLIENT_CERT"], "key": ["CLIENT_KEY"] }
                            ]
                        }
                    },
                    "socketSettings": {
                        "bindToDevice": "eth0",
                        "mark": 42,
                        "tcpFastOpen": true,
                        "mptcp": true
                    }
                },
                "mux": { "enabled": true, "concurrency": 4 }
            }),
            json!({
                "tag": "vless-hu",
                "protocol": "vless",
                "domainStrategy": "UseIP6",
                "settings": {
                    "address": "vless.example.com",
                    "port": 443,
                    "uuid": "22222222-2222-2222-2222-222222222222"
                },
                "streamSettings": {
                    "transport": "httpupgrade",
                    "transportSettings": {
                        "path": "/hu",
                        "header": [{ "key": "Host", "value": "hu.example.com" }]
                    },
                    "security": "tls",
                    "securitySettings": {
                        "serverName": "hu.example.com",
                        "nextProtocol": ["http/1.1"]
                    }
                }
            }),
            json!({
                "tag": "trojan-grpc",
                "protocol": "trojan",
                "settings": { "address": "t.example.com", "port": 443, "password": "pw" },
                "streamSettings": {
                    "transport": "grpc",
                    "transportSettings": { "serviceName": "grpc-svc", "multiMode": true },
                    "security": "utls",
                    "securitySettings": { "imitate": "android_11_okhttp", "tlsConfig": { "serverName": "t.example.com" } }
                }
            }),
        ];
        items.extend(v2fly_protocol_outbounds());
        items
    }

    fn v2fly_protocol_outbounds() -> Vec<Value> {
        vec![
            json!({
                "tag": "ss-aes128",
                "protocol": "shadowsocks",
                "settings": { "address": "ss1.example.com", "port": 8388, "method": "AES_128_GCM", "password": "p1" }
            }),
            json!({
                "tag": "ss-aes256",
                "protocol": "shadowsocks",
                "settings": { "address": "ss2.example.com", "port": 8388, "method": "AES_256_GCM", "password": "p2" }
            }),
            json!({
                "tag": "ss-chacha",
                "protocol": "shadowsocks",
                "settings": { "address": "ss3.example.com", "port": 8388, "method": "CHACHA20_POLY1305", "password": "p3" }
            }),
            json!({
                "tag": "ss-none",
                "protocol": "shadowsocks",
                "settings": { "address": "ss4.example.com", "port": 8388, "method": "NONE", "password": "p4" }
            }),
            json!({
                "tag": "socks-v5",
                "protocol": "socks",
                "settings": { "address": "socks.example.com", "port": 1080, "user": "u", "pass": "p" }
            }),
            json!({
                "tag": "http-v5",
                "protocol": "http",
                "settings": { "address": "http.example.com", "port": 8080, "user": "u", "pass": "p" }
            }),
            json!({
                "tag": "hy2-v5",
                "protocol": "hysteria2",
                "settings": { "server": [{ "address": "hy2.example.com", "port": 443 }] },
                "streamSettings": {
                    "transport": "hysteria2",
                    "transportSettings": { "password": "hy2-secret" },
                    "security": "tls",
                    "securitySettings": { "serverName": "hy2.example.com", "nextProtocol": ["h3"] }
                }
            }),
            json!({
                "tag": "kcp-v5",
                "protocol": "vmess",
                "settings": { "address": "kcp.example.com", "port": 12345, "uuid": "33333333-3333-3333-3333-333333333333" },
                "streamSettings": {
                    "transport": "kcp",
                    "transportSettings": {
                        "mtu": 1350,
                        "tti": 20,
                        "seed": "kcp-seed",
                        "headerConfig": { "type": "srtp" }
                    }
                }
            }),
            json!({
                "tag": "direct-v5",
                "protocol": "freedom",
                "domainStrategy": "UseIP"
            }),
            json!({ "tag": "block-v5", "protocol": "blackhole" }),
        ]
    }

    fn v2fly_unsupported_nodes() -> Vec<IrNode> {
        let mut nodes = v2fly_unsupported_vless_vmess();
        nodes.extend(v2fly_unsupported_other_protocols());
        nodes
    }

    fn v2fly_unsupported_vless_vmess() -> Vec<IrNode> {
        vec![
            IrNode::new(
                "reality",
                IrProtocol::Vless(Box::new(VlessProxy {
                    server: "a".to_owned(),
                    port: 443,
                    uuid: "u".to_owned(),
                    flow: None,
                    encryption: None,
                    packet_encoding: None,
                    client_version: None,
                    transport: None,
                    tls: Some(TlsOptions {
                        enabled: true,
                        reality: Some(RealityOptions {
                            public_key: "pk".to_owned(),
                            short_id: None,
                            spider_x: None,
                        }),
                        ..TlsOptions::default()
                    }),
                    multiplex: None,
                })),
            ),
            IrNode::new(
                "flow",
                IrProtocol::Vless(Box::new(VlessProxy {
                    server: "a".to_owned(),
                    port: 443,
                    uuid: "u".to_owned(),
                    flow: Some("xtls-rprx-vision".to_owned()),
                    encryption: None,
                    packet_encoding: None,
                    client_version: None,
                    transport: None,
                    tls: None,
                    multiplex: None,
                })),
            ),
            IrNode::new(
                "xhttp",
                IrProtocol::Vmess(Box::new(VmessProxy {
                    server: "a".to_owned(),
                    port: 443,
                    uuid: "u".to_owned(),
                    alter_id: 0,
                    cipher: "auto".to_owned(),
                    global_padding: None,
                    authenticated_length: None,
                    packet_encoding: None,
                    transport: Some(Transport::Xhttp(Box::default())),
                    tls: None,
                    multiplex: None,
                })),
            ),
        ]
    }

    fn v2fly_unsupported_other_protocols() -> Vec<IrNode> {
        vec![
            IrNode::new(
                "ss2022",
                IrProtocol::Shadowsocks(ShadowsocksProxy {
                    server: Some("a".to_owned()),
                    port: Some(8388),
                    cipher: "2022-blake3-aes-128-gcm".to_owned(),
                    password: "pw".to_owned(),
                    plugin: None,
                    udp_over_tcp: None,
                    multiplex: None,
                }),
            ),
            IrNode::new(
                "wg",
                IrProtocol::WireGuard(Box::new(WireGuardProxy {
                    address_cidr: vec!["10.0.0.2/32".to_owned()],
                    private_key: "k".to_owned(),
                    mtu: None,
                    peers: Vec::new(),
                    awg: None,
                })),
            ),
            IrNode::new(
                "tuic",
                IrProtocol::Tuic(TuicProxy {
                    server: "a".to_owned(),
                    port: 443,
                    uuid: "u".to_owned(),
                    password: None,
                    heartbeat_ms: None,
                    zero_rtt_handshake: None,
                    udp_relay_mode: None,
                    congestion_control: None,
                    udp_over_stream: None,
                    tls: TlsOptions::default(),
                }),
            ),
            IrNode::new(
                "hy2-salamander",
                IrProtocol::Hysteria2(Hysteria2Proxy {
                    server: "a".to_owned(),
                    port: 443,
                    server_ports: Vec::new(),
                    hop_interval: None,
                    up_mbps: None,
                    down_mbps: None,
                    password: "pw".to_owned(),
                    obfs_salamander_password: Some("sal".to_owned()),
                    tls: TlsOptions {
                        enabled: true,
                        ..TlsOptions::default()
                    },
                }),
            ),
            IrNode::new(
                "ech",
                IrProtocol::Trojan(Box::new(TrojanProxy {
                    server: "a".to_owned(),
                    port: 443,
                    password: "pw".to_owned(),
                    transport: None,
                    tls: Some(TlsOptions {
                        enabled: true,
                        ech: Some(EchOptions {
                            config_base64: Some("AEX+DQ==".to_owned()),
                            query_server_name: None,
                        }),
                        ..TlsOptions::default()
                    }),
                    multiplex: None,
                })),
            ),
        ]
    }

    #[test]
    fn xray_v4_nested_round_trips_through_v26_flat() {
        let mut outbounds = xray_v4_stream_outbounds(&pin_base64());
        outbounds.extend(xray_v4_other_outbounds());
        let v4_doc = json!({ "outbounds": outbounds });

        let parsed = parse_input(&v4_doc.to_string(), "src", Some(Format::Xray)).unwrap();
        assert_eq!(parsed.document.nodes.len(), 11);
        assert_eq!(parsed.warnings.len(), 2);
        assert!(parsed.warnings.iter().any(|w| w.contains("madeup")));
        assert!(
            parsed
                .warnings
                .iter()
                .any(|w| w.contains("expected JSON object"))
        );

        let emitted =
            emit_document(&parsed.document, Format::Xray, &EmitOptions::default()).unwrap();
        assert_no_warnings(&emitted.warnings);

        let v26 = parse_json_value(&emitted.content);
        let out = v26["outbounds"].as_array().unwrap();
        assert_eq!(out.len(), 11);

        let vless_cfg = &out[0];
        assert_eq!(vless_cfg["settings"]["address"], "vless.example.com");
        assert!(vless_cfg["settings"].get("vnext").is_none());
        assert_eq!(vless_cfg["streamSettings"]["method"], "raw");
        assert_eq!(
            vless_cfg["streamSettings"]["sockopt"]["dialerProxy"],
            "front"
        );
        assert_eq!(vless_cfg["streamSettings"]["security"], "reality");
        assert_eq!(vless_cfg["mux"]["xudpProxyUDP443"], "reject");

        let vmess_entry = &out[1];
        assert_eq!(
            vmess_entry["settings"]["experiments"],
            "AuthenticatedLength"
        );
        assert_eq!(
            vmess_entry["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],
            PIN_HEX
        );
        assert_eq!(
            vmess_entry["streamSettings"]["tlsSettings"]["echConfigList"],
            "AEX+DQ=="
        );
        assert!(vmess_entry["streamSettings"].get("rawSettings").is_some());

        let direct_out = &out[9];
        assert_eq!(direct_out["settings"]["domainStrategy"], "UseIPv4");
        assert!(direct_out.get("streamSettings").is_none());

        let reparsed = parse_input(&emitted.content, "src", None).unwrap();
        assert_eq!(reparsed.document, parsed.document);
        assert_no_warnings(&reparsed.warnings);
    }

    #[test]
    fn xray_bare_array_and_xhttp_mkcp_grpc_httpupgrade_round_trip() {
        let mkcp_node = json!({
            "tag": "mkcp-node",
            "protocol": "vmess",
            "settings": {
                "address": "kcp.example.com",
                "port": 20000,
                "id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                "security": "auto"
            },
            "streamSettings": {
                "method": "mkcp",
                "kcpSettings": {
                    "mtu": 1350,
                    "tti": 20,
                    "uplinkCapacity": 5,
                    "downlinkCapacity": 20,
                    "congestion": true,
                    "readBufferSize": 2,
                    "writeBufferSize": 2
                },
                "finalmask": {
                    "udp": [{
                        "type": "mkcp-legacy",
                        "settings": { "header": "wechat", "value": "seed-123" }
                    }]
                }
            }
        });
        let grpc_node = json!({
            "tag": "grpc-node",
            "protocol": "trojan",
            "settings": { "address": "grpc.example.com", "port": 443, "password": "pw" },
            "streamSettings": {
                "method": "grpc",
                "grpcSettings": {
                    "serviceName": "svc",
                    "authority": "auth.example.com",
                    "multiMode": true
                }
            }
        });
        let hu_node = json!({
            "tag": "hu-node",
            "protocol": "vless",
            "settings": { "address": "hu.example.com", "port": 443, "id": "cccccccc-cccc-cccc-cccc-cccccccccccc" },
            "streamSettings": {
                "method": "httpupgrade",
                "httpupgradeSettings": {
                    "path": "/hu",
                    "host": "hu.example.com",
                    "headers": { "X-Hu": "1" }
                }
            }
        });
        let bare = Value::Array(vec![xray_xhttp_node(), mkcp_node, grpc_node, hu_node]);

        let parsed = parse_input(&bare.to_string(), "bare", Some(Format::Xray)).unwrap();
        assert_eq!(parsed.document.nodes.len(), 4);
        assert_no_warnings(&parsed.warnings);

        let emitted =
            emit_document(&parsed.document, Format::Xray, &EmitOptions::default()).unwrap();
        assert_no_warnings(&emitted.warnings);
        let v26 = parse_json_value(&emitted.content);
        assert_eq!(v26["outbounds"][0]["streamSettings"]["method"], "xhttp");
        assert_eq!(
            v26["outbounds"][1]["streamSettings"]["finalmask"]["udp"][0]["type"],
            "mkcp-legacy"
        );
        assert_eq!(
            v26["outbounds"][1]["streamSettings"]["finalmask"]["udp"][0]["settings"]["header"],
            "wechat"
        );
        assert_eq!(
            v26["outbounds"][1]["streamSettings"]["finalmask"]["udp"][0]["settings"]["value"],
            "seed-123"
        );

        let reparsed = parse_input(&emitted.content, "bare", Some(Format::Xray)).unwrap();
        assert_eq!(reparsed.document, parsed.document);
    }

    #[test]
    fn xray_emit_warns_and_skips_unsupported_protocols_and_security_layers() {
        let doc = IrDocument {
            nodes: xray_unsupported_nodes(sample_tls()),
        };

        let emitted = emit_document(&doc, Format::Xray, &EmitOptions::default()).unwrap();
        let out = parse_json_value(&emitted.content);
        assert_eq!(out["outbounds"].as_array().unwrap().len(), 0);
        assert_eq!(emitted.warnings.len(), doc.nodes.len());
    }

    #[test]
    fn v2fly_v5_and_metadata_subscription_round_trip() {
        let doc = json!({ "outbounds": v2fly_sample_outbounds(&pin_base64()) });
        let parsed = parse_input(&doc.to_string(), "sub", None).unwrap();
        assert_eq!(parsed.document.nodes.len(), 13);
        assert_no_warnings(&parsed.warnings);
        assert_eq!(parsed.document.nodes[0].tag, "sub-vmess-ws");
        assert_eq!(
            parsed.document.nodes[0].dial.ip_version,
            Some(IpStrategy::Ipv4Only)
        );
        assert_eq!(
            parsed.document.nodes[1].dial.ip_version,
            Some(IpStrategy::Ipv6Only)
        );
        assert_eq!(
            parsed.document.nodes[11].dial.ip_version,
            Some(IpStrategy::Dual)
        );

        if let IrProtocol::Shadowsocks(ss) = &parsed.document.nodes[5].protocol {
            assert_eq!(ss.cipher, "chacha20-ietf-poly1305");
        } else {
            panic!("expected shadowsocks");
        }

        let emitted =
            emit_document(&parsed.document, Format::V2Fly, &EmitOptions::default()).unwrap();
        assert_no_warnings(&emitted.warnings);
        let out = parse_json_value(&emitted.content);
        let outbounds = out["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), 13);

        assert_eq!(outbounds[0]["streamSettings"]["security"], "utls");
        assert_eq!(
            outbounds[0]["streamSettings"]["securitySettings"]["imitate"],
            "chrome_auto"
        );
        assert_eq!(
            outbounds[0]["streamSettings"]["transportSettings"]["header"],
            json!([
                { "key": "Host", "value": "ws.example.com" },
                { "key": "X-Custom", "value": "abc" }
            ])
        );
        assert_eq!(
            outbounds[1]["streamSettings"]["transportSettings"]["header"],
            json!([{ "key": "Host", "value": "hu.example.com" }])
        );
        assert_eq!(
            outbounds[2]["streamSettings"]["securitySettings"]["imitate"],
            "android_11_okhttp"
        );
        assert_eq!(outbounds[3]["settings"]["method"], "AES_128_GCM");
        assert_eq!(outbounds[4]["settings"]["method"], "AES_256_GCM");
        assert_eq!(outbounds[5]["settings"]["method"], "CHACHA20_POLY1305");
        assert_eq!(outbounds[6]["settings"]["method"], "NONE");
        assert_eq!(
            outbounds[9]["settings"]["server"][0]["address"],
            "hy2.example.com"
        );
        assert_eq!(outbounds[9]["streamSettings"]["transport"], "hysteria2");
        assert_eq!(
            outbounds[9]["streamSettings"]["transportSettings"]["password"],
            "hy2-secret"
        );
        assert_eq!(outbounds[0]["domainStrategy"], "UseIP4");
        assert_eq!(
            outbounds[0]["streamSettings"]["socketSettings"]["bindToDevice"],
            "eth0"
        );
        assert_eq!(
            outbounds[0]["streamSettings"]["socketSettings"]["mptcp"],
            true
        );
        assert!(
            outbounds[0]["streamSettings"]["socketSettings"]
                .get("domainStrategy")
                .is_none()
        );
        assert_eq!(outbounds[1]["domainStrategy"], "UseIP6");
        assert_eq!(outbounds[11]["domainStrategy"], "UseIP");
        assert!(outbounds[11].get("settings").is_none());

        let reparsed = parse_input(&emitted.content, "sub", None).unwrap();
        assert_eq!(reparsed.document, parsed.document);
    }

    #[test]
    fn v2fly_maps_all_utls_imitate_profiles_and_skips_unsupported_features() {
        for (ir_fp, v5_imitate, expected_ir) in [
            ("chrome", "chrome_auto", "chrome"),
            ("firefox", "firefox_auto", "firefox"),
            ("safari", "safari_auto", "safari"),
            ("ios", "ios_auto", "ios"),
            ("edge", "edge_auto", "edge"),
            ("360", "360_auto", "360"),
            ("qq", "qq_auto", "qq"),
            ("android", "android_11_okhttp", "android"),
            ("random", "randomized", "randomized"),
            ("randomized", "randomized", "randomized"),
        ] {
            let doc = IrDocument {
                nodes: vec![IrNode::new(
                    "n",
                    IrProtocol::Trojan(Box::new(TrojanProxy {
                        server: "s.example.com".to_owned(),
                        port: 443,
                        password: "pw".to_owned(),
                        transport: None,
                        tls: Some(TlsOptions {
                            enabled: true,
                            server_name: Some("s.example.com".to_owned()),
                            utls_fingerprint: Some(ir_fp.to_owned()),
                            ..TlsOptions::default()
                        }),
                        multiplex: None,
                    })),
                )],
            };
            let emitted = emit_document(&doc, Format::V2Fly, &EmitOptions::default()).unwrap();
            let val = parse_json_value(&emitted.content);
            assert_eq!(val["outbounds"][0]["streamSettings"]["security"], "utls");
            assert_eq!(
                val["outbounds"][0]["streamSettings"]["securitySettings"]["imitate"],
                v5_imitate
            );
            let reparsed = parse_input(&emitted.content, "test", Some(Format::V2Fly)).unwrap();
            let IrProtocol::Trojan(tr) = &reparsed.document.nodes[0].protocol else {
                panic!("expected trojan");
            };
            assert_eq!(
                tr.tls.as_ref().and_then(|t| t.utls_fingerprint.as_deref()),
                Some(expected_ir)
            );
        }

        let unsupported = IrDocument {
            nodes: v2fly_unsupported_nodes(),
        };
        let emitted = emit_document(&unsupported, Format::V2Fly, &EmitOptions::default()).unwrap();
        let val = parse_json_value(&emitted.content);
        assert_eq!(val["outbounds"].as_array().unwrap().len(), 0);
        assert_eq!(emitted.warnings.len(), unsupported.nodes.len());
    }

    #[test]
    fn cross_transpile_v2fly_to_xray_converts_pin_and_preserves_utls() {
        let v5 = json!({
            "outbounds": [{
                "tag": "cross",
                "protocol": "vmess",
                "settings": {
                    "address": "cross.example.com",
                    "port": 443,
                    "uuid": "44444444-4444-4444-4444-444444444444"
                },
                "streamSettings": {
                    "transport": "ws",
                    "transportSettings": {
                        "path": "/stream",
                        "header": [{ "key": "Host", "value": "cross.example.com" }]
                    },
                    "security": "utls",
                    "securitySettings": {
                        "imitate": "firefox_auto",
                        "tlsConfig": {
                            "serverName": "cross.example.com",
                            "nextProtocol": ["http/1.1"],
                            "pinnedPeerCertificateChainSha256": [pin_base64()]
                        }
                    }
                }
            }]
        });

        let emitted = transpile(
            &v5.to_string(),
            "v5",
            None,
            Format::Xray,
            &EmitOptions::default(),
        )
        .unwrap();
        assert_no_warnings(&emitted.warnings);

        let xray = parse_json_value(&emitted.content);
        let node = &xray["outbounds"][0];
        assert_eq!(node["streamSettings"]["method"], "ws");
        assert_eq!(node["streamSettings"]["security"], "tls");
        assert_eq!(
            node["streamSettings"]["tlsSettings"]["fingerprint"],
            "firefox"
        );
        assert_eq!(
            node["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],
            PIN_HEX
        );
        assert_eq!(
            node["streamSettings"]["wsSettings"]["host"],
            "cross.example.com"
        );

        let reparsed = parse_input(&emitted.content, "xray", None).unwrap();
        let IrProtocol::Vmess(vm) = &reparsed.document.nodes[0].protocol else {
            panic!("expected vmess");
        };
        assert_eq!(
            vm.tls.as_ref().unwrap().pinned_cert_sha256,
            vec![pin_digest()]
        );
        assert_eq!(
            vm.transport,
            Some(Transport::Ws(WsTransport {
                path: Some("/stream".to_owned()),
                headers: BTreeMap::from([("Host".to_owned(), "cross.example.com".to_owned())]),
                max_early_data: None,
                early_data_header_name: None,
            }))
        );
        assert_eq!(
            format_sha256_hex(&vm.tls.as_ref().unwrap().pinned_cert_sha256[0]),
            PIN_HEX
        );
    }

    #[test]
    fn v2fly_asis_domain_strategy_and_chacha_alias_emit_cleanly() {
        let input = json!({
            "outbounds": [{
                "tag": "asis-node",
                "protocol": "freedom",
                "settings": { "domainStrategy": "AsIs" }
            }]
        });
        let parsed = parse_input(&input.to_string(), "v5", Some(Format::V2Fly)).unwrap();
        assert_eq!(parsed.document.nodes[0].dial.ip_version, None);

        let ss_alias = IrDocument {
            nodes: vec![IrNode::new(
                "ss-alias",
                IrProtocol::Shadowsocks(ShadowsocksProxy {
                    server: Some("ss.example.com".to_owned()),
                    port: Some(8388),
                    cipher: "chacha20-poly1305".to_owned(),
                    password: "pw".to_owned(),
                    plugin: None,
                    udp_over_tcp: None,
                    multiplex: None,
                }),
            )],
        };
        let emitted = emit_document(&ss_alias, Format::V2Fly, &EmitOptions::default()).unwrap();
        let out = parse_json_value(&emitted.content);
        assert_eq!(
            out["outbounds"][0]["settings"]["method"],
            "CHACHA20_POLY1305"
        );
    }

    #[test]
    fn rejects_explicit_no_security_on_xray_hysteria2_and_warns_unpinned_v2fly_insecure() {
        let hy2_none = json!({
            "outbounds": [{
                "tag": "bad-hy2",
                "protocol": "hysteria",
                "settings": { "version": 2, "address": "hy2.example.com", "port": 443 },
                "streamSettings": {
                    "method": "hysteria",
                    "security": "none",
                    "hysteriaSettings": { "version": 2, "auth": "pw" }
                }
            }]
        });
        let parsed = parse_input(&hy2_none.to_string(), "src", Some(Format::Xray)).unwrap();
        assert_eq!(parsed.document.nodes.len(), 0);
        assert_eq!(parsed.warnings.len(), 1);
        assert!(parsed.warnings[0].contains("requires TLS"));

        let unpinned_doc = IrDocument {
            nodes: vec![IrNode::new(
                "unpinned",
                IrProtocol::Trojan(Box::new(TrojanProxy {
                    server: "t.example.com".to_owned(),
                    port: 443,
                    password: "pw".to_owned(),
                    transport: None,
                    tls: Some(TlsOptions {
                        enabled: true,
                        insecure: true,
                        ..TlsOptions::default()
                    }),
                    multiplex: None,
                })),
            )],
        };
        let emitted = emit_document(&unpinned_doc, Format::V2Fly, &EmitOptions::default()).unwrap();
        assert_eq!(emitted.warnings.len(), 1);
        assert!(emitted.warnings[0].contains("unpinned allowInsecure"));
        let val = parse_json_value(&emitted.content);
        assert_eq!(
            val["outbounds"][0]["streamSettings"]["securitySettings"]["allowInsecure"],
            true
        );
    }

    #[test]
    fn enforces_tls_and_pin_invariants_and_omp_regression_cases() {
        let masque_none = json!({
            "outbounds": [{
                "tag": "bad-masque",
                "protocol": "masque",
                "settings": { "address": "engage.cloudflareclient.com", "port": 443 },
                "streamSettings": {
                    "method": "masque",
                    "security": "none",
                    "masqueSettings": { "warp": { "privateKey": "priv" } }
                }
            }]
        });
        let masque_parsed =
            parse_input(&masque_none.to_string(), "src", Some(Format::Xray)).unwrap();
        assert_eq!(masque_parsed.document.nodes.len(), 0);
        assert!(masque_parsed.warnings[0].contains("requires TLS"));

        let hy2_v5_none = json!({
            "outbounds": [{
                "tag": "bad-hy2-v5",
                "protocol": "hysteria2",
                "settings": { "server": [{ "address": "hy2.example.com", "port": 443 }] },
                "streamSettings": {
                    "transport": "hysteria2",
                    "transportSettings": { "password": "pw" },
                    "security": "none"
                }
            }]
        });
        let hy2_parsed = parse_input(&hy2_v5_none.to_string(), "src", Some(Format::V2Fly)).unwrap();
        assert_eq!(hy2_parsed.document.nodes.len(), 0);
        assert!(hy2_parsed.warnings[0].contains("requires TLS"));

        let unpinned_flag = json!({
            "outbounds": [{
                "tag": "pinned-flag-without-pin",
                "protocol": "trojan",
                "settings": { "address": "t.example.com", "port": 443, "password": "pw" },
                "streamSettings": {
                    "security": "tls",
                    "securitySettings": {
                        "serverName": "t.example.com",
                        "allowInsecureIfPinnedPeerCertificate": true
                    }
                }
            }]
        });
        let flag_parsed =
            parse_input(&unpinned_flag.to_string(), "src", Some(Format::V2Fly)).unwrap();
        let IrProtocol::Trojan(tr) = &flag_parsed.document.nodes[0].protocol else {
            panic!("expected trojan");
        };
        assert!(!tr.tls.as_ref().unwrap().insecure);
    }

    #[test]
    fn xray_ss_uot_false_xhttp_top_level_and_ws_speed_query() {
        let xray_regressions = json!({
            "outbounds": [
                {
                    "tag": "ss-uot-false",
                    "protocol": "shadowsocks",
                    "settings": {
                        "address": "ss.example.com",
                        "port": 8388,
                        "method": "aes-128-gcm",
                        "password": "pw",
                        "uot": false,
                        "uotVersion": 2
                    }
                },
                {
                    "tag": "xhttp-top-level",
                    "protocol": "vless",
                    "settings": {
                        "address": "x.example.com",
                        "port": 443,
                        "id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
                    },
                    "streamSettings": {
                        "method": "xhttp",
                        "xhttpSettings": {
                            "path": "/top",
                            "headers": { "X-Top": "1" },
                            "uplinkChunkSize": "1024-4096",
                            "xmux": { "maxConnections": 2 }
                        }
                    }
                }
            ]
        });
        let reg_parsed =
            parse_input(&xray_regressions.to_string(), "src", Some(Format::Xray)).unwrap();
        assert_eq!(reg_parsed.document.nodes.len(), 2);
        assert!(
            reg_parsed
                .warnings
                .iter()
                .any(|w| w.contains("uplinkChunkSize"))
        );
        let IrProtocol::Shadowsocks(ss) = &reg_parsed.document.nodes[0].protocol else {
            panic!("expected shadowsocks");
        };
        assert_eq!(ss.udp_over_tcp, None);
        let IrProtocol::Vless(vl) = &reg_parsed.document.nodes[1].protocol else {
            panic!("expected vless");
        };
        let Some(Transport::Xhttp(xh)) = &vl.transport else {
            panic!("expected xhttp");
        };
        assert_eq!(xh.headers.get("X-Top").map(String::as_str), Some("1"));
        assert_eq!(xh.uplink_chunk_size, None);
        assert!(xh.reuse_settings.is_some());

        let ws_speed = IrDocument {
            nodes: vec![IrNode::new(
                "ws-ed",
                IrProtocol::Vmess(Box::new(VmessProxy {
                    server: "w.example.com".to_owned(),
                    port: 443,
                    uuid: "11111111-1111-1111-1111-111111111111".to_owned(),
                    alter_id: 0,
                    cipher: "auto".to_owned(),
                    global_padding: None,
                    authenticated_length: None,
                    packet_encoding: None,
                    transport: Some(Transport::Ws(WsTransport {
                        path: Some("/ws?speed=fast#frag".to_owned()),
                        headers: BTreeMap::new(),
                        max_early_data: Some(2048),
                        early_data_header_name: None,
                    })),
                    tls: None,
                    multiplex: None,
                })),
            )],
        };
        let ws_out = emit_document(&ws_speed, Format::Xray, &EmitOptions::default()).unwrap();
        let ws_json = parse_json_value(&ws_out.content);
        assert_eq!(
            ws_json["outbounds"][0]["streamSettings"]["wsSettings"]["path"],
            "/ws?speed=fast&ed=2048#frag"
        );
    }

    #[test]
    fn xhttp_extra_preserves_unspecified_top_level_fields() {
        let doc = json!({
            "outbounds": [{
                "tag": "xhttp-merged",
                "protocol": "vless",
                "settings": {
                    "address": "x.example.com",
                    "port": 443,
                    "id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
                },
                "streamSettings": {
                    "method": "xhttp",
                    "xhttpSettings": {
                        "path": "/merged",
                        "noGRPCHeader": true,
                        "xPaddingBytes": "100-200",
                        "xPaddingMethod": "repeat-x",
                        "uplinkHTTPMethod": "PUT",
                        "uplinkChunkSize": 2048,
                        "extra": {
                            "headers": { "X-Extra": "1" },
                            "xPaddingMethod": "tokenish"
                        }
                    }
                }
            }]
        });
        let parsed = parse_input(&doc.to_string(), "src", Some(Format::Xray)).unwrap();
        assert_no_warnings(&parsed.warnings);
        let IrProtocol::Vless(vl) = &parsed.document.nodes[0].protocol else {
            panic!("expected vless");
        };
        let Some(Transport::Xhttp(xh)) = &vl.transport else {
            panic!("expected xhttp");
        };
        assert_eq!(xh.headers.get("X-Extra").map(String::as_str), Some("1"));
        assert_eq!(xh.no_grpc_header, Some(true));
        assert_eq!(
            xh.x_padding_bytes
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("100-200")
        );
        assert_eq!(xh.x_padding_method.as_deref(), Some("tokenish"));
        assert_eq!(xh.uplink_http_method.as_deref(), Some("PUT"));
        assert_eq!(xh.uplink_chunk_size, Some(2048));
    }

    #[test]
    fn v2fly_skips_vmess_alter_id_and_explicit_cipher() {
        let make_vmess = |tag: &str, alter_id: u32, cipher: &str| {
            IrNode::new(
                tag,
                IrProtocol::Vmess(Box::new(VmessProxy {
                    server: "vmess.example.com".to_owned(),
                    port: 443,
                    uuid: "11111111-1111-4111-8111-111111111111".to_owned(),
                    alter_id,
                    cipher: cipher.to_owned(),
                    global_padding: None,
                    authenticated_length: None,
                    packet_encoding: None,
                    transport: None,
                    tls: None,
                    multiplex: None,
                })),
            )
        };

        let doc = IrDocument {
            nodes: vec![
                make_vmess("legacy-aid", 1, "auto"),
                make_vmess("explicit-cipher", 0, "aes-128-gcm"),
                make_vmess("ok-auto", 0, "auto"),
                make_vmess("ok-upper-auto", 0, "AUTO"),
                make_vmess("ok-empty-cipher", 0, ""),
            ],
        };

        let emitted = emit_document(&doc, Format::V2Fly, &EmitOptions::default()).unwrap();
        let val = parse_json_value(&emitted.content);
        let outbounds = val["outbounds"].as_array().unwrap();
        let tags: Vec<&str> = outbounds
            .iter()
            .filter_map(|item| item["tag"].as_str())
            .collect();
        assert_eq!(tags, vec!["ok-auto", "ok-upper-auto", "ok-empty-cipher"]);
        for outbound in outbounds {
            let settings = outbound["settings"].as_object().unwrap();
            assert!(!settings.contains_key("alterId"), "outbound={outbound}");
            assert!(!settings.contains_key("security"), "outbound={outbound}");
        }
        assert_eq!(emitted.warnings.len(), 2, "warnings={:?}", emitted.warnings);
        assert!(emitted.warnings[0].contains("alterId"));
        assert!(emitted.warnings[1].contains("non-auto VMess cipher"));
    }

    #[test]
    fn xray_parses_fork_naive_and_both_xray_and_v2fly_skip_naive_emit() {
        let fork_doc = json!({
            "outbounds": [
                {
                    "tag": "naive-fork",
                    "protocol": "naive",
                    "settings": {
                        "address": "naive.example.com",
                        "port": 443,
                        "user": "alice",
                        "pass": "secret",
                        "quic": true,
                        "serverName": "fallback.example.com",
                        "headers": {
                            "X-Test": ["1", "2"]
                        },
                        "insecureConcurrency": 3,
                        "receiveWindow": 131_072
                    },
                    "streamSettings": {
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": "sni.example.com"
                        },
                        "sockopt": {
                            "dialerProxy": "front"
                        }
                    }
                },
                {
                    "tag": "naive-no-tls",
                    "protocol": "naive",
                    "settings": {
                        "address": "bad.example.com",
                        "port": 80
                    },
                    "streamSettings": {
                        "security": "none"
                    }
                }
            ]
        });

        let parsed = parse_input(&fork_doc.to_string(), "fork.json", Some(Format::Xray)).unwrap();
        assert_eq!(parsed.document.nodes.len(), 1);
        assert_eq!(parsed.warnings.len(), 1, "warnings={:?}", parsed.warnings);

        let node = &parsed.document.nodes[0];
        assert_eq!(node.dial.detour.as_deref(), Some("front"));
        let IrProtocol::Naive(naive) = &node.protocol else {
            panic!("expected naive");
        };
        assert_eq!(naive.network, NaiveNetwork::Quic);
        assert_eq!(naive.username.as_deref(), Some("alice"));
        assert_eq!(naive.password.as_deref(), Some("secret"));
        assert_eq!(naive.tls.server_name.as_deref(), Some("sni.example.com"));
        assert_eq!(naive.insecure_concurrency, Some(3));
        assert_eq!(naive.stream_receive_window, Some(RangeOrInt::Int(131_072)));
        assert_eq!(
            naive.extra_headers,
            vec![
                ("X-Test".to_owned(), "1".to_owned()),
                ("X-Test".to_owned(), "2".to_owned()),
            ]
        );

        let naive_doc = IrDocument {
            nodes: vec![IrNode::new(
                "naive-out",
                IrProtocol::Naive(NaiveProxy {
                    server: "naive.example.com".to_owned(),
                    port: 443,
                    username: Some("u".to_owned()),
                    password: Some("p".to_owned()),
                    network: NaiveNetwork::Https,
                    insecure_concurrency: None,
                    extra_headers: Vec::new(),
                    udp_over_tcp: None,
                    quic_congestion_control: None,
                    stream_receive_window: None,
                    quic_session_receive_window: None,
                    idle_timeout_secs: None,
                    tunnel_timeout_secs: None,
                    tls: sample_tls(),
                }),
            )],
        };
        for target in [Format::Xray, Format::V2Fly] {
            let emitted = emit_document(&naive_doc, target, &EmitOptions::default()).unwrap();
            let val = parse_json_value(&emitted.content);
            assert_eq!(val["outbounds"].as_array().unwrap().len(), 0);
            assert_eq!(emitted.warnings.len(), 1);
            assert!(
                emitted.warnings[0].contains("NaiveProxy"),
                "target={target} warning={}",
                emitted.warnings[0]
            );
        }
    }

    #[test]
    fn xray_fork_naive_rejects_incompatible_tls_constraints_without_stale_warnings() {
        let pin = pin_base64();
        let bad_doc = json!({
            "outbounds": [
                {
                    "tag": "naive-reality",
                    "protocol": "naive",
                    "settings": { "address": "n.example.com", "port": 443 },
                    "streamSettings": { "security": "reality", "realitySettings": { "publicKey": "pk" } }
                },
                {
                    "tag": "naive-insecure",
                    "protocol": "naive",
                    "settings": { "address": "n.example.com", "port": 443 },
                    "streamSettings": { "security": "tls", "tlsSettings": { "allowInsecure": true } }
                },
                {
                    "tag": "naive-alpn",
                    "protocol": "naive",
                    "settings": { "address": "n.example.com", "port": 443 },
                    "streamSettings": { "security": "tls", "tlsSettings": { "alpn": ["h2"] } }
                },
                {
                    "tag": "naive-utls",
                    "protocol": "naive",
                    "settings": { "address": "n.example.com", "port": 443 },
                    "streamSettings": { "security": "tls", "tlsSettings": { "fingerprint": "chrome" } }
                },
                {
                    "tag": "naive-pin",
                    "protocol": "naive",
                    "settings": { "address": "n.example.com", "port": 443 },
                    "streamSettings": { "security": "tls", "tlsSettings": { "pinnedPeerCertSha256": [pin, "bad-pin"] } }
                },
                {
                    "tag": "naive-mtls",
                    "protocol": "naive",
                    "settings": { "address": "n.example.com", "port": 443 },
                    "streamSettings": {
                        "security": "tls",
                        "tlsSettings": {
                            "certificates": [{ "certificate": ["CERT"], "key": ["KEY"] }]
                        }
                    }
                }
            ]
        });
        let parsed =
            parse_input(&bad_doc.to_string(), "bad-fork.json", Some(Format::Xray)).unwrap();
        assert_eq!(parsed.document.nodes, Vec::<IrNode>::new());
        assert_eq!(parsed.warnings.len(), 6, "warnings={:?}", parsed.warnings);
    }
}
