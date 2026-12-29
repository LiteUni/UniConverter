//! Integration tests for all 14 standard Clash protocol converters and field shapes.
//!
//! Full `convert::convert` orchestration tests (selector/urltest grouping and warning collection)
//! live in `proto-ext` once `convert::convert` is wired up.

#[cfg(test)]
mod tests {
    use clash2sing_box_core::envelope::{self, ConvertedProxy};
    use clash2sing_box_core::options::SingboxVariant;
    use clash2sing_box_core::protocols::{self, std_protocols};
    use clash2sing_box_core::schema_shape::FieldShape;
    use serde_json::{Map, Value, json};

    fn as_map(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            other => panic!("expected object, got {other}"),
        }
    }

    fn convert_proxy(value: Value) -> ConvertedProxy {
        protocols::convert_proxy(&as_map(value), SingboxVariant::Upstream).unwrap()
    }

    fn convert_outbound(value: Value) -> Value {
        let converted = convert_proxy(value);
        assert_eq!(
            converted.endpoints,
            Vec::<Value>::new(),
            "unexpected endpoints"
        );
        assert_eq!(converted.outbounds.len(), 1, "expected one outbound");
        converted.outbounds.into_iter().next().unwrap()
    }

    fn convert_endpoint(value: Value) -> Value {
        let converted = convert_proxy(value);
        assert_eq!(
            converted.outbounds,
            Vec::<Value>::new(),
            "unexpected outbounds"
        );
        assert_eq!(converted.endpoints.len(), 1, "expected one endpoint");
        converted.endpoints.into_iter().next().unwrap()
    }

    fn convert_err(value: Value) -> String {
        protocols::convert_proxy(&as_map(value), SingboxVariant::Upstream)
            .unwrap_err()
            .to_string()
    }

    fn keys(value: &Value) -> Vec<&str> {
        value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect()
    }

    // --- anytls ---

    #[test]
    fn anytls_converts_basic_tls_and_session_options() {
        let minimal = convert_outbound(json!({
            "name": "test-anytls",
            "server": "1.2.3.4",
            "port": 443,
            "type": "anytls",
            "password": "my-secret",
        }));
        assert_eq!(
            minimal,
            json!({
                "type": "anytls",
                "tag": "test-anytls",
                "server": "1.2.3.4",
                "server_port": 443,
                "password": "my-secret",
                "tls": { "enabled": true },
            })
        );

        let full = convert_outbound(json!({
            "type": "anytls",
            "name": "anytls-02",
            "server": "203.0.113.10",
            "port": 8443,
            "password": "secure-password-456",
            "udp": true,
            "ip-version": "dual",
            "tls": true,
            "tfo": true,
            "mptcp": true,
            "skip-cert-verify": true,
            "alpn": ["h2", "http/1.1"],
            "sni": "example.com",
            "certificate": "-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAL...\n-----END CERTIFICATE-----",
            "private-key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq...\n-----END PRIVATE KEY-----",
            "idle-session-check-interval": 60,
            "idle-session-timeout": 300,
            "min-idle-session": 2,
        }));
        assert_eq!(full["type"], json!("anytls"));
        assert_eq!(full["server"], json!("203.0.113.10"));
        assert_eq!(full["server_port"], json!(8443));
        assert_eq!(full["password"], json!("secure-password-456"));
        assert_eq!(full["tcp_multi_path"], json!(true));
        assert!(full.get("tcp_fast_open").is_none());
        assert!(full.get("network").is_none());
        assert_eq!(full["tls"]["server_name"], json!("example.com"));
        assert_eq!(full["tls"]["insecure"], json!(true));
        assert_eq!(full["tls"]["alpn"], json!(["h2", "http/1.1"]));
        assert_eq!(full["idle_session_check_interval"], json!("60s"));
        assert_eq!(full["idle_session_timeout"], json!("300s"));
        assert_eq!(full["min_idle_session"], json!(2));
    }

    #[test]
    fn anytls_converts_individual_interval_timeout_and_min_idle() {
        let base = |extra: Value| {
            let mut obj = as_map(json!({
                "name": "test",
                "server": "1.2.3.4",
                "port": 443,
                "type": "anytls",
                "password": "pass",
            }));
            for (k, v) in as_map(extra) {
                obj.insert(k, v);
            }
            convert_outbound(Value::Object(obj))
        };

        assert_eq!(
            base(json!({ "idle-session-check-interval": 30 }))["idle_session_check_interval"],
            json!("30s")
        );
        assert_eq!(
            base(json!({ "idle-session-timeout": 120 }))["idle_session_timeout"],
            json!("120s")
        );
        assert_eq!(
            base(json!({ "min-idle-session": 5 }))["min_idle_session"],
            json!(5)
        );
        assert_eq!(
            base(json!({ "idle-session-check-interval": 0 }))["idle_session_check_interval"],
            json!("0s")
        );
    }

    // --- direct & reject ---

    #[test]
    fn direct_converts_without_server_port_or_network() {
        assert_eq!(
            convert_outbound(json!({ "type": "direct", "name": "direct-out" })),
            json!({ "type": "direct", "tag": "direct-out" })
        );

        let with_dial = convert_outbound(json!({
            "type": "direct",
            "name": "direct-out",
            "interface-name": "en0",
            "routing-mark": 100,
            "udp": false,
        }));
        assert_eq!(with_dial["bind_interface"], json!("en0"));
        assert_eq!(with_dial["routing_mark"], json!(100));
        assert!(with_dial.get("network").is_none());
    }

    #[test]
    fn reject_converts_to_bare_block_outbound() {
        assert_eq!(
            convert_outbound(json!({
                "type": "reject",
                "name": "blocked",
                "interface-name": "en0",
            })),
            json!({ "type": "block", "tag": "blocked" })
        );
    }

    // --- http ---

    #[test]
    fn http_converts_auth_and_optional_tls() {
        let minimal = convert_outbound(json!({
            "name": "test-http",
            "server": "10.0.0.1",
            "port": 8080,
            "type": "http",
        }));
        assert_eq!(
            minimal,
            json!({
                "type": "http",
                "tag": "test-http",
                "server": "10.0.0.1",
                "server_port": 8080,
            })
        );

        let user_and_pass = convert_outbound(json!({
            "name": "test",
            "server": "10.0.0.1",
            "port": 8080,
            "type": "http",
            "username": "admin",
            "password": "secret",
        }));
        assert_eq!(user_and_pass["username"], json!("admin"));
        assert_eq!(user_and_pass["password"], json!("secret"));

        let user_only = convert_outbound(json!({
            "name": "test",
            "server": "10.0.0.1",
            "port": 8080,
            "type": "http",
            "username": "admin",
        }));
        assert_eq!(user_only["username"], json!("admin"));
        assert!(user_only.get("password").is_none());

        let pass_only = convert_outbound(json!({
            "name": "test",
            "server": "10.0.0.1",
            "port": 8080,
            "type": "http",
            "password": "secret",
        }));
        assert!(pass_only.get("username").is_none());
        assert!(pass_only.get("password").is_none());

        let with_tls = convert_outbound(json!({
            "name": "test",
            "server": "10.0.0.1",
            "port": 443,
            "type": "http",
            "tls": true,
            "sni": "proxy.example.com",
            "skip-cert-verify": true,
        }));
        assert_eq!(
            with_tls["tls"],
            json!({
                "enabled": true,
                "server_name": "proxy.example.com",
                "insecure": true,
            })
        );

        // Invalid TLS fields are still rejected even when tls is false/absent.
        assert!(
            convert_err(json!({
                "name": "test",
                "server": "10.0.0.1",
                "port": 8080,
                "type": "http",
                "alpn": "not-an-array",
            }))
            .contains("alpn")
        );
    }

    // --- hysteria ---

    #[test]
    fn hysteria_converts_udp_and_rejects_unsupported_protocols() {
        let minimal = convert_outbound(json!({
            "name": "test-hy",
            "server": "1.2.3.4",
            "port": 443,
            "type": "hysteria",
            "protocol": "udp",
            "up": "100 Mbps",
            "down": "200 Mbps",
        }));
        assert_eq!(
            minimal,
            json!({
                "type": "hysteria",
                "tag": "test-hy",
                "server": "1.2.3.4",
                "server_port": 443,
                "up": "100 Mbps",
                "down": "200 Mbps",
                "tls": { "enabled": true },
            })
        );

        let full = convert_outbound(json!({
            "type": "hysteria",
            "name": "hysteria-02",
            "server": "203.0.113.30",
            "port": 443,
            "protocol": "udp",
            "up": "100 Mbps",
            "down": "500 Mbps",
            "auth-str": "hysteria-auth-token",
            "obfs": "salamander",
            "udp": false,
            "sni": "hysteria.example.com",
        }));
        assert_eq!(full["network"], json!("tcp"));
        assert_eq!(full["obfs"], json!("salamander"));
        assert_eq!(full["auth_str"], json!("hysteria-auth-token"));
        assert_eq!(full["tls"]["server_name"], json!("hysteria.example.com"));

        for protocol in ["faketcp", "wechat-video"] {
            assert_eq!(
                convert_err(json!({
                    "name": "test",
                    "server": "1.2.3.4",
                    "port": 443,
                    "type": "hysteria",
                    "protocol": protocol,
                    "up": "100",
                    "down": "200",
                })),
                format!("sing-box does not support the Hysteria protocol \"{protocol}\"")
            );
        }
    }

    // --- hysteria2 ---

    #[test]
    fn hysteria2_converts_speeds_ports_obfs_tls_and_dial_fields() {
        let minimal = convert_outbound(json!({
            "name": "test-hy2",
            "server": "1.2.3.4",
            "port": 443,
            "type": "hysteria2",
            "password": "my-password",
        }));
        assert_eq!(
            minimal,
            json!({
                "type": "hysteria2",
                "tag": "test-hy2",
                "server": "1.2.3.4",
                "server_port": 443,
                "password": "my-password",
                "tls": { "enabled": true },
            })
        );

        let full = convert_outbound(json!({
            "type": "hysteria2",
            "name": "hysteria2-02",
            "server": "203.0.113.40",
            "port": 8443,
            "password": "hy2-secure-password",
            "up": "80 Mbps",
            "down": "400 Mbps",
            "obfs": "salamander",
            "obfs-password": "obfs-secret",
            "ports": "10000-20000",
            "hop-interval": "30s",
            "fingerprint": "7EA15B96CE1E4D4C",
            "reality-opts": { "public-key": "abc123", "short-id": "def456" },
            "ech-opts": { "enable": true, "config": "Y3VzdG9tLWVjaC1jb25maWc=" },
            "sni": "hy2.example.com",
            "tfo": true,
            "mptcp": true,
            "interface-name": "eth0",
            "routing-mark": 255,
        }));
        assert_eq!(full["up_mbps"], json!(80));
        assert_eq!(full["down_mbps"], json!(400));
        assert_eq!(full["server_ports"], json!(["10000:20000"]));
        assert_eq!(full["hop_interval"], json!("30s"));
        assert_eq!(
            full["obfs"],
            json!({ "type": "salamander", "password": "obfs-secret" })
        );
        assert_eq!(
            full["tls"]["reality"],
            json!({ "enabled": true, "public_key": "abc123", "short_id": "def456" })
        );
        assert!(full["tls"].get("utls").is_none());
        assert!(full["tls"].get("certificate_sha256").is_none());
        assert_eq!(full["tcp_fast_open"], json!(true));
        assert_eq!(full["tcp_multi_path"], json!(true));
        assert_eq!(full["bind_interface"], json!("eth0"));
        assert_eq!(full["routing_mark"], json!(255));
    }

    #[test]
    fn hysteria2_normalizes_port_lists_and_ignores_invalid_speeds() {
        let comma = convert_outbound(json!({
            "name": "p", "server": "1.2.3.4", "port": 443, "type": "hysteria2", "password": "pw",
            "ports": "443,8443", "up": "abc", "down": "-10 Mbps",
        }));
        assert_eq!(comma["server_ports"], json!(["443:443", "8443:8443"]));
        assert!(comma.get("up_mbps").is_none());
        assert!(comma.get("down_mbps").is_none());

        let slash = convert_outbound(json!({
            "name": "p", "server": "1.2.3.4", "port": 443, "type": "hysteria2", "password": "pw",
            "ports": "443/8443", "up": "100 Mbps", "down": "-0 Mbps",
        }));
        assert_eq!(slash["server_ports"], json!(["443:443", "8443:8443"]));
        assert_eq!(slash["up_mbps"], json!(100));
        assert_eq!(slash["down_mbps"], json!(0));

        let too_many = vec!["443"; 1025].join(",");
        assert!(
            convert_err(json!({
                "name": "p", "server": "1.2.3.4", "port": 443, "type": "hysteria2", "password": "pw",
                "ports": too_many,
            }))
            .contains("too many port entries"),
            "expected oversized ports list to be rejected"
        );
    }

    // --- shadowsocks & shadow-tls ---

    #[test]
    fn shadowsocks_converts_basic_plugins_and_udp_over_tcp() {
        let base = convert_outbound(json!({
            "name": "test-ss",
            "server": "1.2.3.4",
            "port": 8388,
            "type": "ss",
            "cipher": "aes-256-gcm",
            "password": "test-pass",
        }));
        assert_eq!(
            base,
            json!({
                "type": "shadowsocks",
                "tag": "test-ss",
                "server": "1.2.3.4",
                "server_port": 8388,
                "method": "aes-256-gcm",
                "password": "test-pass",
            })
        );

        let obfs = convert_outbound(json!({
            "name": "ss", "server": "1.2.3.4", "port": 8388, "type": "ss",
            "cipher": "aes-256-gcm", "password": "pw",
            "plugin": "obfs",
            "plugin-opts": { "mode": "http", "host": "example.com", "tls": true, "path": "/ignored" },
        }));
        assert_eq!(obfs["plugin"], json!("obfs-local"));
        assert_eq!(obfs["plugin_opts"], json!("mode=http;host=example.com"));

        let obfs_no_opts = convert_outbound(json!({
            "name": "ss", "server": "1.2.3.4", "port": 8388, "type": "ss",
            "cipher": "aes-256-gcm", "password": "pw",
            "plugin": "obfs",
        }));
        assert_eq!(obfs_no_opts["plugin_opts"], json!(""));

        let v2ray = convert_outbound(json!({
            "name": "ss-02", "server": "203.0.113.50", "port": 443, "type": "ss",
            "cipher": "2022-blake3-aes-256-gcm", "password": "ss-secure-password",
            "plugin": "v2ray-plugin",
            "plugin-opts": {
                "mode": "websocket",
                "tls": true,
                "host": "cdn.example.com",
                "path": "/ss",
                "mux": true,
            },
            "udp-over-tcp": true,
            "udp-over-tcp-version": 2,
        }));
        assert_eq!(v2ray["plugin"], json!("v2ray-plugin"));
        assert_eq!(
            v2ray["plugin_opts"],
            json!("mode=websocket;host=cdn.example.com;tls;path=/ss;mux=true")
        );

        let escaped = convert_outbound(json!({
            "name": "ss-esc", "server": "1.2.3.4", "port": 443, "type": "ss",
            "cipher": "aes-256-gcm", "password": "pw",
            "plugin": "v2ray-plugin",
            "plugin-opts": {
                "mode": "websocket",
                "host": "a.example;cert=/etc/passwd",
                "path": "/ws?x=1\\2",
            },
        }));
        assert_eq!(
            escaped["plugin_opts"],
            json!("mode=websocket;host=a.example\\;cert\\=/etc/passwd;path=/ws?x\\=1\\\\2")
        );
        assert_eq!(
            v2ray["udp_over_tcp"],
            json!({ "enabled": true, "version": 2 })
        );

        let uot_no_ver = convert_outbound(json!({
            "name": "ss", "server": "1.2.3.4", "port": 8388, "type": "ss",
            "cipher": "aes-256-gcm", "password": "pw",
            "udp-over-tcp": true,
        }));
        assert_eq!(uot_no_ver["udp_over_tcp"], json!({ "enabled": true }));

        assert!(
            convert_err(json!({
                "name": "ss", "server": "1.2.3.4", "port": 8388, "type": "ss",
                "cipher": "aes-256-gcm", "password": "pw",
                "udp-over-tcp-version": 3,
            }))
            .contains("udp-over-tcp-version")
        );
    }

    #[test]
    fn shadowsocks_shadow_tls_emits_two_outbound_chain_and_validates_version() {
        let proxy = json!({
            "type": "ss",
            "name": "ss-stls",
            "server": "1.2.3.4",
            "port": 443,
            "cipher": "2022-blake3-aes-128-gcm",
            "password": "inner-password",
            "plugin": "shadow-tls",
            "client-fingerprint": "chrome",
            "dialer-proxy": "upstream",
            "udp": false,
            "plugin-opts": { "host": "cloud.tencent.com", "password": "stls-password", "version": "3" },
        });

        let converted = convert_proxy(proxy);
        assert_eq!(converted.tag, "ss-stls");
        assert_eq!(envelope::primary_type(&converted), Some("shadowsocks"));
        assert_eq!(converted.outbounds.len(), 2);
        assert_eq!(
            converted.endpoints,
            Vec::<Value>::new(),
            "unexpected endpoints"
        );

        let inner = &converted.outbounds[0];
        let shell = &converted.outbounds[1];
        assert!(inner.get("server").is_none());
        assert!(inner.get("server_port").is_none());
        assert!(inner.get("plugin").is_none());
        assert_eq!(inner["detour"], json!("ss-stls-shadowtls"));
        assert_eq!(inner["network"], json!("tcp"));
        assert_eq!(inner["method"], json!("2022-blake3-aes-128-gcm"));
        assert_eq!(inner["password"], json!("inner-password"));
        assert_eq!(
            keys(inner),
            vec!["type", "tag", "method", "password", "detour", "network"]
        );

        assert_eq!(
            shell,
            &json!({
                "type": "shadowtls",
                "tag": "ss-stls-shadowtls",
                "server": "1.2.3.4",
                "server_port": 443,
                "detour": "upstream",
                "version": 3,
                "password": "stls-password",
                "tls": {
                    "enabled": true,
                    "server_name": "cloud.tencent.com",
                    "utls": { "enabled": true, "fingerprint": "chrome" },
                },
            })
        );

        assert!(
            convert_err(json!({
                "type": "ss",
                "name": "ss-stls",
                "server": "1.2.3.4",
                "port": 443,
                "cipher": "2022-blake3-aes-128-gcm",
                "password": "inner-password",
                "plugin": "shadow-tls",
                "plugin-opts": { "version": 4 },
            }))
            .contains("ShadowTLS version 4")
        );
    }

    // --- snell ---

    #[test]
    fn snell_converts_v4_only_and_validates_obfs_mode() {
        let v4 = convert_outbound(json!({
            "type": "snell",
            "name": "snell-01",
            "server": "1.2.3.4",
            "port": 443,
            "psk": "secret",
            "version": 4,
            "reuse": true,
        }));
        assert_eq!(
            v4,
            json!({
                "type": "snell",
                "tag": "snell-01",
                "server": "1.2.3.4",
                "server_port": 443,
                "version": 4,
                "psk": "secret",
                "reuse": true,
            })
        );

        let v4_str = convert_outbound(json!({
            "type": "snell",
            "name": "snell-01",
            "server": "1.2.3.4",
            "port": 443,
            "psk": "secret",
            "version": "4",
            "obfs-opts": { "mode": "none", "host": "ignored.example" },
        }));
        assert!(v4_str.get("obfs_mode").is_none());
        assert!(v4_str.get("obfs_host").is_none());

        for version in [1, 2, 3, 5] {
            assert!(
                convert_err(json!({
                    "type": "snell",
                    "name": "snell-01",
                    "server": "1.2.3.4",
                    "port": 443,
                    "psk": "secret",
                    "version": version,
                }))
                .contains("Snell versions 4 and 6")
            );
        }

        assert!(
            convert_err(json!({
                "type": "snell",
                "name": "snell-01",
                "server": "1.2.3.4",
                "port": 443,
                "psk": "secret",
            }))
            .contains("uses version 1")
        );

        for mode in ["http", "tls"] {
            let out = convert_outbound(json!({
                "type": "snell",
                "name": "snell-01",
                "server": "1.2.3.4",
                "port": 443,
                "psk": "secret",
                "version": 4,
                "obfs-opts": { "mode": mode, "host": "bing.com" },
            }));
            assert_eq!(out["obfs_mode"], json!(mode));
            assert_eq!(out["obfs_host"], json!("bing.com"));
        }

        assert!(
            convert_err(json!({
                "type": "snell",
                "name": "snell-01",
                "server": "1.2.3.4",
                "port": 443,
                "psk": "secret",
                "version": 4,
                "obfs-opts": { "mode": "shadow-tls" },
            }))
            .contains("obfs mode \"shadow-tls\"")
        );
    }

    // --- socks5 ---

    #[test]
    fn socks5_converts_auth_and_rejects_tls() {
        assert_eq!(
            convert_outbound(json!({
                "name": "test-socks",
                "server": "1.2.3.4",
                "port": 1080,
                "type": "socks5",
            })),
            json!({
                "type": "socks",
                "tag": "test-socks",
                "server": "1.2.3.4",
                "server_port": 1080,
            })
        );

        let with_user = convert_outbound(json!({
            "name": "test-socks", "server": "1.2.3.4", "port": 1080, "type": "socks5",
            "username": "user1",
        }));
        assert_eq!(with_user["username"], json!("user1"));
        assert!(with_user.get("password").is_none());

        let with_auth = convert_outbound(json!({
            "name": "test-socks", "server": "1.2.3.4", "port": 1080, "type": "socks5",
            "username": "user1", "password": "pass1",
        }));
        assert_eq!(with_auth["username"], json!("user1"));
        assert_eq!(with_auth["password"], json!("pass1"));

        let pass_only = convert_outbound(json!({
            "name": "test-socks", "server": "1.2.3.4", "port": 1080, "type": "socks5",
            "password": "pass1",
        }));
        assert!(pass_only.get("username").is_none());
        assert!(pass_only.get("password").is_none());

        assert_eq!(
            convert_err(json!({
                "name": "test-socks", "server": "1.2.3.4", "port": 1080, "type": "socks5",
                "tls": true,
            })),
            "sing-box does not support a TLS layer on SOCKS"
        );
    }

    // --- ssh ---

    #[test]
    fn ssh_converts_all_fields_and_dial_options() {
        assert_eq!(
            convert_outbound(json!({
                "name": "test-ssh",
                "server": "1.2.3.4",
                "port": 22,
                "type": "ssh",
                "username": "root",
            })),
            json!({
                "type": "ssh",
                "tag": "test-ssh",
                "server": "1.2.3.4",
                "server_port": 22,
                "user": "root",
            })
        );

        let full = convert_outbound(json!({
            "type": "ssh",
            "name": "ssh-02",
            "server": "203.0.113.70",
            "port": 2222,
            "username": "admin",
            "password": "ssh-password",
            "private-key": "-----BEGIN OPENSSH PRIVATE KEY-----",
            "private-key-passphrase": "my-passphrase",
            "host-key": ["ssh-rsa AAAA..."],
            "host-key-algorithms": ["ssh-rsa", "ssh-ed25519"],
            "interface-name": "eth0",
            "routing-mark": 100,
            "tfo": true,
            "mptcp": true,
            "dialer-proxy": "proxy-chain",
        }));
        assert_eq!(
            full,
            json!({
                "type": "ssh",
                "tag": "ssh-02",
                "server": "203.0.113.70",
                "server_port": 2222,
                "detour": "proxy-chain",
                "bind_interface": "eth0",
                "routing_mark": 100,
                "tcp_fast_open": true,
                "tcp_multi_path": true,
                "user": "admin",
                "password": "ssh-password",
                "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----",
                "private_key_passphrase": "my-passphrase",
                "host_key": ["ssh-rsa AAAA..."],
                "host_key_algorithms": ["ssh-rsa", "ssh-ed25519"],
            })
        );
    }

    // --- trojan ---

    #[test]
    fn trojan_converts_tls_and_transports() {
        assert_eq!(
            convert_outbound(json!({
                "name": "test-trojan",
                "server": "1.2.3.4",
                "port": 443,
                "type": "trojan",
                "password": "trojan-pass",
            })),
            json!({
                "type": "trojan",
                "tag": "test-trojan",
                "server": "1.2.3.4",
                "server_port": 443,
                "password": "trojan-pass",
                "tls": { "enabled": true },
            })
        );

        let full_tls = convert_outbound(json!({
            "name": "test-trojan",
            "server": "1.2.3.4",
            "port": 443,
            "type": "trojan",
            "password": "trojan-pass",
            "sni": "full.example.com",
            "alpn": ["h2", "http/1.1"],
            "skip-cert-verify": true,
        }));
        assert_eq!(
            full_tls["tls"],
            json!({
                "enabled": true,
                "server_name": "full.example.com",
                "alpn": ["h2", "http/1.1"],
                "insecure": true,
            })
        );

        let ws = convert_outbound(json!({
            "type": "trojan",
            "name": "t",
            "server": "1.2.3.4",
            "port": 443,
            "password": "p",
            "network": "ws",
            "ws-opts": { "path": "/tj", "headers": { "Host": "ws.example.com" } },
        }));
        assert_eq!(
            ws["transport"],
            json!({ "type": "ws", "path": "/tj", "headers": { "Host": "ws.example.com" } })
        );

        let grpc = convert_outbound(json!({
            "type": "trojan",
            "name": "t",
            "server": "1.2.3.4",
            "port": 443,
            "password": "p",
            "network": "grpc",
            "grpc-opts": { "grpc-service-name": "TrojanService" },
        }));
        assert_eq!(
            grpc["transport"],
            json!({ "type": "grpc", "service_name": "TrojanService" })
        );
    }

    // --- tuic ---

    #[test]
    fn tuic_converts_fields_and_prefers_udp_over_stream() {
        let minimal = convert_outbound(json!({
            "name": "test-tuic",
            "server": "1.2.3.4",
            "port": 443,
            "type": "tuic",
            "uuid": "b831381d-678a-4521-a398-a97113b03679",
        }));
        assert_eq!(
            minimal,
            json!({
                "type": "tuic",
                "tag": "test-tuic",
                "server": "1.2.3.4",
                "server_port": 443,
                "uuid": "b831381d-678a-4521-a398-a97113b03679",
                "tls": { "enabled": true },
            })
        );

        let relay = convert_outbound(json!({
            "name": "test-tuic",
            "server": "1.2.3.4",
            "port": 443,
            "type": "tuic",
            "uuid": "b831381d-678a-4521-a398-a97113b03679",
            "heartbeat-interval": 5500,
            "reduce-rtt": false,
            "udp-relay-mode": "quic",
            "udp-over-stream": false,
        }));
        assert_eq!(relay["heartbeat"], json!("5.5s"));
        assert_eq!(relay["udp_relay_mode"], json!("quic"));
        assert!(relay.get("zero_rtt_handshake").is_none());
        assert!(relay.get("udp_over_stream").is_none());

        let full = convert_outbound(json!({
            "name": "test-tuic",
            "server": "1.2.3.4",
            "port": 443,
            "type": "tuic",
            "uuid": "b831381d-678a-4521-a398-a97113b03679",
            "password": "pass123",
            "heartbeat-interval": 10000,
            "reduce-rtt": true,
            "udp-relay-mode": "native",
            "congestion-controller": "cubic",
            "udp-over-stream": true,
            "sni": "full.example.com",
            "alpn": ["h3", "h3-29"],
        }));
        assert_eq!(
            full,
            json!({
                "type": "tuic",
                "tag": "test-tuic",
                "server": "1.2.3.4",
                "server_port": 443,
                "uuid": "b831381d-678a-4521-a398-a97113b03679",
                "password": "pass123",
                "heartbeat": "10s",
                "zero_rtt_handshake": true,
                "congestion_control": "cubic",
                "udp_over_stream": true,
                "tls": {
                    "enabled": true,
                    "server_name": "full.example.com",
                    "alpn": ["h3", "h3-29"],
                },
            })
        );
    }

    // --- tailscale ---

    #[test]
    fn tailscale_converts_to_endpoint_without_network() {
        let ep = convert_endpoint(json!({
            "type": "tailscale",
            "name": "ts-01",
            "auth-key": "tskey-auth-xxx",
            "control-url": "https://headscale.example.com",
            "state-dir": "/var/lib/ts",
            "ephemeral": true,
            "hostname": "my-node",
            "accept-routes": true,
            "exit-node": "auto:any",
            "exit-node-allow-lan-access": true,
            "udp": false,
        }));
        assert_eq!(
            ep,
            json!({
                "type": "tailscale",
                "tag": "ts-01",
                "auth_key": "tskey-auth-xxx",
                "control_url": "https://headscale.example.com",
                "state_directory": "/var/lib/ts",
                "ephemeral": true,
                "hostname": "my-node",
                "accept_routes": true,
                "exit_node": "auto:any",
                "exit_node_allow_lan_access": true,
            })
        );
        assert!(ep.get("network").is_none());
    }

    // --- openvpn ---

    #[test]
    fn openvpn_converts_tls_tun_endpoint_and_rejects_tap() {
        let base_ca = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----";
        let default_port = convert_endpoint(json!({
            "type": "openvpn",
            "name": "ovpn-01",
            "server": "1.2.3.4",
            "ca": base_ca,
            "cert": "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----",
            "key": "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----",
            "username": "user",
            "password": "pass",
            "proto": "udp",
            "udp": false,
            "cipher": "AES-128-GCM",
            "ping": 10,
            "ping-restart": 120,
            "handshake-timeout": 60,
        }));
        assert_eq!(default_port["type"], json!("openvpn-client"));
        assert_eq!(default_port["server_port"], json!(1194));
        assert_eq!(default_port["network"], json!("udp"));
        assert_eq!(default_port["tls"]["certificate"], json!([base_ca]));
        assert!(
            default_port["tls"]["client_certificate"][0]
                .as_str()
                .unwrap()
                .contains("CERT")
        );
        assert!(
            default_port["tls"]["client_key"][0]
                .as_str()
                .unwrap()
                .contains("KEY")
        );
        assert_eq!(default_port["data_ciphers_fallback"], json!("AES-128-GCM"));
        assert_eq!(default_port["ping_interval"], json!("10s"));
        assert_eq!(default_port["ping_restart"], json!("120s"));
        assert_eq!(default_port["handshake_window"], json!("60s"));

        let explicit_fallback = convert_endpoint(json!({
            "type": "openvpn",
            "name": "ovpn-01",
            "server": "1.2.3.4",
            "port": 443,
            "proto": "tcp",
            "cipher": "AES-128-GCM",
            "data-ciphers-fallback": "AES-256-CBC",
            "ping": 0,
        }));
        assert_eq!(explicit_fallback["server_port"], json!(443));
        assert_eq!(explicit_fallback["network"], json!("tcp"));
        assert_eq!(
            explicit_fallback["data_ciphers_fallback"],
            json!("AES-256-CBC")
        );
        assert!(explicit_fallback.get("ping_interval").is_none());

        for (clash_key, singbox_type) in [
            ("tls-crypt-v2", "tls_crypt_v2"),
            ("tls-crypt", "tls_crypt"),
            ("tls-auth", "tls_auth"),
        ] {
            let ep = convert_endpoint(json!({
                "type": "openvpn",
                "name": "ovpn-01",
                "server": "1.2.3.4",
                clash_key: "KEYDATA",
            }));
            assert_eq!(ep["tls"]["control_wrap"]["type"], json!(singbox_type));
            assert_eq!(ep["tls"]["control_wrap"]["key"], json!(["KEYDATA"]));
        }

        let dir_client = convert_endpoint(json!({
            "type": "openvpn",
            "name": "ovpn-01",
            "server": "1.2.3.4",
            "tls-auth": "K",
            "key-direction": "client",
        }));
        assert_eq!(
            dir_client["tls"]["control_wrap"]["direction"],
            json!("client")
        );

        let dir_bidi = convert_endpoint(json!({
            "type": "openvpn",
            "name": "ovpn-01",
            "server": "1.2.3.4",
            "tls-auth": "K",
            "key-direction": "bidirectional",
        }));
        assert!(dir_bidi["tls"]["control_wrap"].get("direction").is_none());

        assert!(
            convert_err(json!({
                "type": "openvpn",
                "name": "ovpn-01",
                "server": "1.2.3.4",
                "dev": "tap",
            }))
            .contains("OpenVPN device \"tap\"")
        );
    }

    // --- FieldShape coverage ---

    fn accepts_str(shape: &FieldShape, path: &[&str]) -> bool {
        let mut current = shape;
        for segment in path {
            let Some(next) = current.field(segment) else {
                return false;
            };
            current = next;
        }
        current.accepts_string()
    }

    fn assert_string_paths(checks: &[(&str, &[&[&str]])]) {
        for (proto, paths) in checks {
            assert!(
                std_protocols::supports_type(proto),
                "expected supports_type({proto})"
            );
            let shape = std_protocols::field_shape(proto).unwrap();
            for path in *paths {
                assert!(
                    accepts_str(shape, path),
                    "expected {proto}.{path:?} to accept string scalars"
                );
            }
        }
    }

    #[test]
    fn field_shapes_cover_outbound_string_fields() {
        assert_string_paths(&[
            (
                "anytls",
                &[
                    &["name"],
                    &["server"],
                    &["password"],
                    &["sni"],
                    &["reality-opts", "short-id"],
                    &["ech-opts", "config"],
                ],
            ),
            (
                "direct",
                &[&["name"], &["interface-name"], &["dialer-proxy"]],
            ),
            (
                "reject",
                &[&["name"], &["interface-name"], &["dialer-proxy"]],
            ),
            (
                "http",
                &[&["name"], &["server"], &["username"], &["password"]],
            ),
            (
                "hysteria",
                &[
                    &["name"],
                    &["server"],
                    &["auth-str"],
                    &["obfs"],
                    &["up"],
                    &["down"],
                ],
            ),
            (
                "hysteria2",
                &[
                    &["password"],
                    &["up"],
                    &["down"],
                    &["obfs"],
                    &["obfs-password"],
                    &["ports"],
                    &["hop-interval"],
                ],
            ),
            (
                "ss",
                &[
                    &["password"],
                    &["client-fingerprint"],
                    &["plugin-opts", "host"],
                    &["plugin-opts", "path"],
                    &["plugin-opts", "password"],
                ],
            ),
            (
                "snell",
                &[
                    &["psk"],
                    &["obfs-opts", "mode"],
                    &["obfs-opts", "host"],
                    &["obfs-opts", "password"],
                ],
            ),
            (
                "socks5",
                &[&["name"], &["username"], &["password"], &["sni"]],
            ),
            (
                "ssh",
                &[
                    &["username"],
                    &["password"],
                    &["private-key"],
                    &["private-key-passphrase"],
                ],
            ),
            (
                "trojan",
                &[
                    &["password"],
                    &["ws-opts", "path"],
                    &["grpc-opts", "grpc-service-name"],
                ],
            ),
            ("tuic", &[&["uuid"], &["password"], &["sni"]]),
        ]);
    }

    #[test]
    fn field_shapes_cover_endpoints_arrays_and_non_string_versions() {
        assert_string_paths(&[
            (
                "tailscale",
                &[
                    &["name"],
                    &["auth-key"],
                    &["control-url"],
                    &["state-dir"],
                    &["hostname"],
                    &["exit-node"],
                ],
            ),
            (
                "openvpn",
                &[
                    &["name"],
                    &["server"],
                    &["username"],
                    &["password"],
                    &["ca"],
                    &["cert"],
                    &["key"],
                    &["tls-auth"],
                    &["tls-crypt"],
                    &["tls-crypt-v2"],
                    &["key-direction"],
                    &["cipher"],
                    &["data-ciphers-fallback"],
                    &["auth"],
                    &["comp-lzo"],
                    &["dev"],
                ],
            ),
        ]);

        assert!(
            std_protocols::field_shape("snell")
                .unwrap()
                .field("version")
                .is_none(),
            "coerced numeric snell.version must not preserve string scalars"
        );
        assert!(
            std_protocols::field_shape("ssh")
                .unwrap()
                .field("host-key")
                .and_then(FieldShape::array_element)
                .is_some_and(FieldShape::accepts_string),
            "ssh.host-key elements must accept strings"
        );
        assert!(
            std_protocols::field_shape("openvpn")
                .unwrap()
                .field("data-ciphers")
                .and_then(FieldShape::array_element)
                .is_some_and(FieldShape::accepts_string),
            "openvpn.data-ciphers elements must accept strings"
        );
        assert!(
            std_protocols::field_shape("anytls")
                .unwrap()
                .field("alpn")
                .and_then(FieldShape::array_element)
                .is_some_and(FieldShape::accepts_string),
            "anytls.alpn elements must accept strings"
        );
    }
}
