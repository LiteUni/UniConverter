//! Integration tests for extended and Hiddify protocol converters.

#[cfg(test)]
mod tests {
    use clash2sing_box_core::options::{Options, SingboxVariant};
    use clash2sing_box_core::protocols::ext_protocols::{field_shape, supports_type};
    use clash2sing_box_core::protocols::std_protocols::VLESS_FLOW;
    use clash2sing_box_core::protocols::{clash_proxy_shape, convert_proxy};
    use clash2sing_box_core::{ConvertedProxy, convert};
    use serde_json::{Map, Value, json};

    fn as_object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            other => panic!("expected object, got {other}"),
        }
    }

    fn convert_one(proxy: Value, variant: SingboxVariant) -> ConvertedProxy {
        convert_proxy(&as_object(proxy), variant).expect("expected proxy conversion to succeed")
    }

    fn convert_err(proxy: Value, variant: SingboxVariant) -> String {
        convert_proxy(&as_object(proxy), variant)
            .expect_err("expected proxy conversion to fail")
            .to_string()
    }

    fn convert_config(proxies: &Value, variant: SingboxVariant) -> Map<String, Value> {
        let clash = as_object(json!({ "proxies": proxies }));
        let options = Options {
            variant,
            outbound: None,
        };
        convert(&clash, &Map::new(), &options)
            .expect("expected convert to succeed")
            .config
    }

    fn find_by_tag<'a>(entries: &'a [Value], tag: &str) -> &'a Value {
        entries
            .iter()
            .find(|entry| entry.get("tag").and_then(Value::as_str) == Some(tag))
            .unwrap_or_else(|| panic!("missing entry with tag {tag}"))
    }

    fn make_vmess(overrides: Value) -> Value {
        let mut base = as_object(json!({
            "name": "test-vmess",
            "server": "1.2.3.4",
            "port": 443,
            "type": "vmess",
            "uuid": "b831381d-678a-4521-a398-a97113b03679",
            "alterId": 0,
            "cipher": "auto",
        }));
        for (k, v) in as_object(overrides) {
            if v.is_null() {
                base.shift_remove(&k);
            } else {
                base.insert(k, v);
            }
        }
        Value::Object(base)
    }

    fn make_vless(overrides: Value) -> Value {
        let mut base = as_object(json!({
            "name": "test-vless",
            "server": "1.2.3.4",
            "port": 443,
            "type": "vless",
            "uuid": "b831381d-678a-4521-a398-a97113b03679",
        }));
        for (k, v) in as_object(overrides) {
            if v.is_null() {
                base.shift_remove(&k);
            } else {
                base.insert(k, v);
            }
        }
        Value::Object(base)
    }

    fn make_wireguard(overrides: Value) -> Value {
        let mut base = as_object(json!({
            "type": "wireguard",
            "name": "wg-01",
            "private-key": "cHJpdmF0ZS1rZXk=",
            "ip": "10.0.0.2",
            "server": "1.2.3.4",
            "port": 51820,
            "public-key": "cHVibGljLWtleQ==",
        }));
        for (k, v) in as_object(overrides) {
            if v.is_null() {
                base.shift_remove(&k);
            } else {
                base.insert(k, v);
            }
        }
        Value::Object(base)
    }

    fn make_mieru(overrides: Value) -> Value {
        let mut base = as_object(json!({
            "type": "mieru",
            "name": "mieru-01",
            "server": "203.0.113.10",
            "transport": "tcp",
            "username": "alice",
            "password": "secret",
        }));
        for (k, v) in as_object(overrides) {
            base.insert(k, v);
        }
        Value::Object(base)
    }

    fn make_sudoku(overrides: Value) -> Value {
        let mut base = as_object(json!({
            "type": "sudoku",
            "name": "sudoku-01",
            "server": "example.com",
            "port": 8443,
            "key": "secret-key",
        }));
        for (k, v) in as_object(overrides) {
            base.insert(k, v);
        }
        Value::Object(base)
    }

    fn make_shadowquic(overrides: Value) -> Value {
        let mut base = as_object(json!({
            "type": "shadowquic",
            "name": "sq-01",
            "server": "203.0.113.10",
            "port": 443,
            "username": "alice",
            "password": "secret",
        }));
        for (k, v) in as_object(overrides) {
            base.insert(k, v);
        }
        Value::Object(base)
    }

    fn make_trusttunnel(overrides: Value) -> Value {
        let mut base = as_object(json!({
            "type": "trusttunnel",
            "name": "tt-01",
            "server": "vpn.example.com",
            "port": 443,
            "username": "alice",
            "password": "secret",
        }));
        for (k, v) in as_object(overrides) {
            base.insert(k, v);
        }
        Value::Object(base)
    }

    fn make_masque(overrides: Value) -> Value {
        let mut base = as_object(json!({
            "type": "masque",
            "name": "masque-01",
            "server": "162.159.198.2",
            "port": 443,
            "private-key": "priv-key-b64",
            "ip": "172.16.0.2",
        }));
        for (k, v) in as_object(overrides) {
            if v.is_null() {
                base.shift_remove(&k);
            } else {
                base.insert(k, v);
            }
        }
        Value::Object(base)
    }

    #[test]
    fn supports_and_exposes_shapes_for_all_ext_protocols() {
        for protocol in [
            "vmess",
            "vless",
            "wireguard",
            "mieru",
            "sudoku",
            "shadowquic",
            "trusttunnel",
            "masque",
        ] {
            assert!(supports_type(protocol), "expected support for {protocol}");
            assert!(
                field_shape(protocol).is_some(),
                "missing field shape for {protocol}"
            );
        }
        assert!(!supports_type("trojan"));
        assert_eq!(VLESS_FLOW, "xtls-rprx-vision");

        let mieru_shape = clash_proxy_shape(Some("mieru"));
        assert!(mieru_shape.field("port-range").unwrap().accepts_string());
        assert!(mieru_shape.field("password").unwrap().accepts_string());

        let sudoku_shape = clash_proxy_shape(Some("sudoku"));
        assert!(sudoku_shape.field("key").unwrap().accepts_string());
        assert!(
            sudoku_shape
                .field("httpmask")
                .unwrap()
                .field("path-root")
                .unwrap()
                .accepts_string()
        );

        let wg_shape = clash_proxy_shape(Some("wireguard"));
        let reserved = wg_shape.field("reserved").unwrap();
        assert!(reserved.accepts_string());
        assert!(reserved.array_element().is_some());
        assert!(
            wg_shape
                .field("amnezia-wg-option")
                .unwrap()
                .field("h1")
                .unwrap()
                .accepts_string()
        );

        let vless_shape = clash_proxy_shape(Some("vless"));
        assert!(
            vless_shape
                .field("xhttp-opts")
                .unwrap()
                .field("x-padding-bytes")
                .unwrap()
                .accepts_string()
        );
    }

    #[test]
    fn vmess_basic_tls_transport_and_packet_encoding() {
        let basic = convert_one(make_vmess(json!({})), SingboxVariant::Upstream);
        assert_eq!(
            basic.outbounds[0],
            json!({
                "type": "vmess",
                "tag": "test-vmess",
                "server": "1.2.3.4",
                "server_port": 443,
                "uuid": "b831381d-678a-4521-a398-a97113b03679",
                "security": "auto",
                "alter_id": 0,
            })
        );
        assert!(basic.outbounds[0].get("tls").is_none());
        assert!(basic.outbounds[0].get("transport").is_none());

        let coerced = convert_one(
            make_vmess(json!({ "cipher": "aes-128-gcm", "alterId": "2" })),
            SingboxVariant::Upstream,
        );
        assert_eq!(coerced.outbounds[0]["security"], "aes-128-gcm");
        assert_eq!(coerced.outbounds[0]["alter_id"], 2);

        let tls_only = convert_one(
            make_vmess(json!({ "tls": true, "sni": "vmess.example.com", "alpn": ["h2"] })),
            SingboxVariant::Upstream,
        );
        assert_eq!(
            tls_only.outbounds[0]["tls"],
            json!({ "enabled": true, "server_name": "vmess.example.com", "alpn": ["h2"] })
        );

        let full = convert_one(
            make_vmess(json!({
                "tls": true,
                "sni": "full.example.com",
                "skip-cert-verify": true,
                "grpc-opts": { "grpc-service-name": "my.service" },
                "packet-encoding": "xudp",
                "global-padding": true,
                "authenticated-length": true,
            })),
            SingboxVariant::Upstream,
        );
        assert_eq!(
            full.outbounds[0]["tls"],
            json!({ "enabled": true, "server_name": "full.example.com", "insecure": true })
        );
        assert_eq!(
            full.outbounds[0]["transport"],
            json!({ "type": "grpc", "service_name": "my.service" })
        );
        assert_eq!(full.outbounds[0]["packet_encoding"], "xudp");
        assert_eq!(full.outbounds[0]["global_padding"], true);
        assert_eq!(full.outbounds[0]["authenticated_length"], true);

        for encoding in ["packetaddr", "xudp"] {
            let res = convert_one(
                make_vmess(json!({ "packet-encoding": encoding })),
                SingboxVariant::Upstream,
            );
            assert_eq!(res.outbounds[0]["packet_encoding"], encoding);
        }
    }

    #[test]
    fn vmess_full_conversion_and_kcp_variant_handling() {
        let config = convert_config(
            &json!([{
                "type": "vmess",
                "name": "vmess-02",
                "server": "203.0.113.100",
                "port": 8443,
                "uuid": "abcdefab-cdef-abcd-efab-cdefabcdefab",
                "alterId": 0,
                "cipher": "aes-128-gcm",
                "network": "ws",
                "ws-opts": {
                    "path": "/vmess",
                    "headers": { "Host": "cdn.example.com" },
                    "max-early-data": 2048,
                    "early-data-header-name": "Sec-WebSocket-Protocol",
                    "v2ray-http-upgrade": false,
                    "v2ray-http-upgrade-fast-open": false,
                },
                "udp": true,
                "ip-version": "dual",
                "tls": true,
                "skip-cert-verify": false,
                "alpn": ["h2", "http/1.1"],
                "servername": "vmess.example.com",
                "sni": "vmess.example.com",
                "certificate": "-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAL...\n-----END CERTIFICATE-----",
                "private-key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq...\n-----END PRIVATE KEY-----",
            }]),
            SingboxVariant::Upstream,
        );
        let outbounds = config["outbounds"].as_array().unwrap();
        let vmess_out = find_by_tag(outbounds, "vmess-02");
        assert_eq!(vmess_out["type"], "vmess");
        assert_eq!(vmess_out["server"], "203.0.113.100");
        assert_eq!(vmess_out["server_port"], 8443);
        assert_eq!(vmess_out["uuid"], "abcdefab-cdef-abcd-efab-cdefabcdefab");
        assert_eq!(vmess_out["security"], "aes-128-gcm");
        assert!(vmess_out.get("tls").is_some());
        assert!(vmess_out.get("transport").is_some());

        let kcp_proxy = make_vmess(json!({
            "network": "kcp",
            "mkcp-opts": {
                "mtu": 1350,
                "tti": 50,
                "uplink-capacity": 20,
                "downlink-capacity": 100,
                "write-buffer": 2_097_152,
                "seed": "secret-seed",
                "header": "wechat-video",
            },
        }));
        let err = convert_err(kcp_proxy.clone(), SingboxVariant::Upstream);
        assert!(err.contains("--variant hiddify"), "unexpected error: {err}");

        let hiddify = convert_one(kcp_proxy, SingboxVariant::Hiddify);
        assert_eq!(
            hiddify.outbounds[0]["transport"],
            json!({
                "type": "kcp",
                "mtu": 1350,
                "tti": 50,
                "uplink_capacity": 20,
                "downlink_capacity": 100,
                "max_sending_window": 2_097_152,
            })
        );
        assert_eq!(
            hiddify.outbounds[0]["finalmask"],
            json!({
                "udp": [
                    { "type": "mkcp-legacy", "settings": { "value": "secret-seed" } },
                    { "type": "mkcp-legacy", "settings": { "header": "wechat" } },
                ]
            })
        );

        let bare = convert_one(
            make_vmess(json!({ "network": "kcp" })),
            SingboxVariant::Hiddify,
        );
        assert_eq!(bare.outbounds[0]["transport"], json!({ "type": "kcp" }));
        assert_eq!(
            bare.outbounds[0]["finalmask"],
            json!({ "udp": [{ "type": "mkcp-legacy" }] })
        );

        let bad_header = convert_err(
            make_vmess(json!({ "network": "kcp", "mkcp-opts": { "header": "unknown-header" } })),
            SingboxVariant::Hiddify,
        );
        assert!(
            bad_header.contains("mKCP header \"unknown-header\""),
            "unexpected error: {bad_header}"
        );
    }

    #[test]
    fn vless_basic_and_reality_ech() {
        let basic = convert_one(make_vless(json!({})), SingboxVariant::Upstream);
        assert_eq!(
            basic.outbounds[0],
            json!({
                "type": "vless",
                "tag": "test-vless",
                "server": "1.2.3.4",
                "server_port": 443,
                "uuid": "b831381d-678a-4521-a398-a97113b03679",
            })
        );

        let tls_ws = convert_one(
            make_vless(json!({
                "security": "tls",
                "tls": true,
                "servername": "ws.example.com",
                "network": "ws",
                "client-fingerprint": "chrome",
                "ws-opts": { "path": "/ws", "headers": { "Host": "ws.example.com" } },
            })),
            SingboxVariant::Upstream,
        );
        assert_eq!(
            tls_ws.outbounds[0]["tls"],
            json!({
                "enabled": true,
                "server_name": "ws.example.com",
                "utls": { "enabled": true, "fingerprint": "chrome" },
            })
        );
        assert_eq!(
            tls_ws.outbounds[0]["transport"],
            json!({ "type": "ws", "path": "/ws", "headers": { "Host": "ws.example.com" } })
        );

        let reality = convert_one(
            make_vless(json!({
                "security": "reality",
                "sni": "reality.example.com",
                "flow": "xtls-rprx-vision",
                "reality-opts": { "public-key": "pubkey123", "short-id": "short456" },
            })),
            SingboxVariant::Upstream,
        );
        assert_eq!(reality.outbounds[0]["flow"], "xtls-rprx-vision");
        assert_eq!(
            reality.outbounds[0]["tls"],
            json!({
                "enabled": true,
                "server_name": "reality.example.com",
                "reality": { "enabled": true, "public_key": "pubkey123", "short_id": "short456" },
            })
        );

        let ech_disabled = convert_one(
            make_vless(json!({ "tls": true, "ech-opts": { "enable": false } })),
            SingboxVariant::Upstream,
        );
        assert!(ech_disabled.outbounds[0]["tls"].get("ech").is_none());

        let no_tls = convert_one(
            make_vless(json!({ "tls": false })),
            SingboxVariant::Upstream,
        );
        assert!(no_tls.outbounds[0].get("tls").is_none());
    }

    #[test]
    fn vless_packet_encoding_and_full_conversion() {
        let packet = convert_one(
            make_vless(json!({ "packet-encoding": "xudp", "encryption": "none", "tfo": true })),
            SingboxVariant::Upstream,
        );
        assert_eq!(packet.outbounds[0]["packet_encoding"], "xudp");
        assert!(packet.outbounds[0].get("encryption").is_none());

        let config = convert_config(
            &json!([
                {
                    "type": "vless",
                    "name": "vless-01",
                    "server": "198.51.100.11",
                    "port": 443,
                    "uuid": "12345678-1234-1234-1234-123456789abc",
                },
                {
                    "type": "vless",
                    "name": "vless-02",
                    "server": "203.0.113.110",
                    "port": 8443,
                    "uuid": "abcdefab-cdef-abcd-efab-cdefabcdefab",
                    "flow": "xtls-rprx-vision",
                    "network": "grpc",
                    "grpc-opts": { "grpc-service-name": "grpc-service" },
                    "tls": true,
                    "alpn": ["h2"],
                    "servername": "vless.example.com",
                    "sni": "vless.example.com",
                },
            ]),
            SingboxVariant::Upstream,
        );
        let outbounds = config["outbounds"].as_array().unwrap();
        let v1 = find_by_tag(outbounds, "vless-01");
        assert_eq!(v1["server"], "198.51.100.11");
        let v2 = find_by_tag(outbounds, "vless-02");
        assert_eq!(v2["flow"], "xtls-rprx-vision");
        assert_eq!(
            v2["transport"],
            json!({ "type": "grpc", "service_name": "grpc-service" })
        );
    }

    #[test]
    fn vless_hiddify_encryption_and_xhttp() {
        let encrypted =
            make_vless(json!({ "encryption": "mlkem768x25519plus.random.0rtt.pubkey" }));
        let enc_err = convert_err(encrypted.clone(), SingboxVariant::Upstream);
        assert!(
            enc_err.contains("--variant hiddify"),
            "unexpected error: {enc_err}"
        );
        let enc_ok = convert_one(encrypted, SingboxVariant::Hiddify);
        assert_eq!(
            enc_ok.outbounds[0]["encryption"],
            "mlkem768x25519plus.random.0rtt.pubkey"
        );

        let xhttp_proxy = make_vless(json!({
            "tls": true,
            "sni": "up.example.com",
            "network": "xhttp",
            "xhttp-opts": {
                "mode": "packet-up",
                "path": "/xhttp",
                "headers": { "Host": "cdn.example.com", "X-Custom": "1" },
                "x-padding-bytes": "100-1000",
                "uplink-chunk-size": "4096",
                "reuse-settings": {
                    "max-connections": 3,
                    "h-max-request-times": "600-900",
                },
                "download-settings": {
                    "server": "down.example.com",
                    "port": 8443,
                    "servername": "down.example.com",
                },
            },
        }));
        let xhttp_err = convert_err(xhttp_proxy.clone(), SingboxVariant::Upstream);
        assert!(
            xhttp_err.contains("--variant hiddify"),
            "unexpected error: {xhttp_err}"
        );

        let xhttp_ok = convert_one(xhttp_proxy, SingboxVariant::Hiddify);
        assert_eq!(
            xhttp_ok.outbounds[0]["transport"],
            json!({
                "type": "xhttp",
                "mode": "packet-up",
                "host": "cdn.example.com",
                "path": "/xhttp",
                "headers": { "X-Custom": "1" },
                "x_padding_bytes": "100-1000",
                "uplink_chunk_size": 4096,
                "xmux": {
                    "max_connections": 3,
                    "h_max_request_times": "600-900",
                },
                "download": {
                    "server": "down.example.com",
                    "server_port": 8443,
                    "host": "cdn.example.com",
                    "path": "/xhttp",
                    "headers": { "X-Custom": "1" },
                    "xmux": {
                        "max_connections": 3,
                        "h_max_request_times": "600-900",
                    },
                    "tls": {
                        "enabled": true,
                        "server_name": "down.example.com",
                    },
                },
            })
        );
    }

    #[test]
    fn vless_hiddify_xhttp_download_tls_and_validation() {
        let no_dl_tls = convert_one(
            make_vless(json!({
                "tls": true,
                "sni": "up.example.com",
                "network": "xhttp",
                "xhttp-opts": {
                    "download-settings": { "server": "down.example.com", "tls": false },
                },
            })),
            SingboxVariant::Hiddify,
        );
        assert_eq!(
            no_dl_tls.outbounds[0]["transport"]["download"],
            json!({ "server": "down.example.com", "server_port": 443 })
        );

        let cases = [
            (
                json!({ "mode": "stream-one", "download-settings": { "server": "down.example.com" } }),
                "stream-one",
            ),
            (
                json!({ "reuse-settings": { "max-connections": 2, "max-concurrency": 4 } }),
                "max-connections and max-concurrency",
            ),
            (json!({ "uplink-chunk-size": "abc" }), "uplink-chunk-size"),
        ];
        for (opts, expected) in cases {
            let err = convert_err(
                make_vless(json!({ "network": "xhttp", "xhttp-opts": opts })),
                SingboxVariant::Hiddify,
            );
            assert!(
                err.contains(expected),
                "expected {expected:?} in error {err:?}"
            );
        }
    }

    #[test]
    fn wireguard_endpoints() {
        let basic = convert_one(make_wireguard(json!({})), SingboxVariant::Upstream);
        assert_eq!(basic.outbounds, Vec::<Value>::new());
        assert_eq!(
            basic.endpoints[0],
            json!({
                "type": "wireguard",
                "tag": "wg-01",
                "address": ["10.0.0.2/32"],
                "private_key": "cHJpdmF0ZS1rZXk=",
                "peers": [{
                    "address": "1.2.3.4",
                    "port": 51820,
                    "public_key": "cHVibGljLWtleQ==",
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                }],
            })
        );

        let cidr = convert_one(
            make_wireguard(json!({ "ip": "10.0.0.2/24", "ipv6": "fd00::2" })),
            SingboxVariant::Upstream,
        );
        assert_eq!(
            cidr.endpoints[0]["address"],
            json!(["10.0.0.2/24", "fd00::2/128"])
        );

        let reserved_b64 = convert_one(
            make_wireguard(json!({ "reserved": "AQID" })),
            SingboxVariant::Upstream,
        );
        assert_eq!(
            reserved_b64.endpoints[0]["peers"][0]["reserved"],
            json!([1, 2, 3])
        );

        let reserved_arr = convert_one(
            make_wireguard(json!({ "reserved": [4, 5, 6] })),
            SingboxVariant::Upstream,
        );
        assert_eq!(
            reserved_arr.endpoints[0]["peers"][0]["reserved"],
            json!([4, 5, 6])
        );

        let multi_peer = convert_one(
            make_wireguard(json!({
                "peers": [
                    { "server": "5.6.7.8", "port": 1234, "public-key": "cGVlci1vbmU=", "allowed-ips": ["10.0.0.0/8"] },
                    { "server": "9.10.11.12", "port": 5678, "public-key": "cGVlci10d28=" },
                ],
            })),
            SingboxVariant::Upstream,
        );
        assert_eq!(
            multi_peer.endpoints[0]["peers"].as_array().unwrap().len(),
            2
        );
        assert_eq!(
            multi_peer.endpoints[0]["peers"][0]["allowed_ips"],
            json!(["10.0.0.0/8"])
        );
        assert_eq!(
            multi_peer.endpoints[0]["peers"][1]["public_key"],
            "cGVlci10d28="
        );

        let missing_ip = convert_err(
            make_wireguard(json!({ "ip": null, "ipv6": null })),
            SingboxVariant::Upstream,
        );
        assert!(missing_ip.contains("\"ip\" or \"ipv6\""));

        let missing_peer = convert_err(
            make_wireguard(json!({ "public-key": null })),
            SingboxVariant::Upstream,
        );
        assert!(missing_peer.contains("\"public-key\" or a \"peers\" list"));

        let with_wg = convert_config(
            &json!([make_wireguard(json!({}))]),
            SingboxVariant::Upstream,
        );
        assert_eq!(with_wg["endpoints"][0]["tag"], "wg-01");
        let selector = with_wg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["type"] == "selector")
            .unwrap();
        assert!(
            selector["outbounds"]
                .as_array()
                .unwrap()
                .contains(&json!("wg-01"))
        );

        let without_wg = convert_config(&json!([make_vmess(json!({}))]), SingboxVariant::Upstream);
        assert!(!without_wg.contains_key("endpoints"));
    }

    #[test]
    fn amneziawg_endpoint_variant_handling() {
        let awg_proxy = make_wireguard(json!({
            "pre-shared-key": "cHNr",
            "amnezia-wg-option": {
                "jc": 4,
                "jmin": 40,
                "jmax": 70,
                "s1": 15,
                "s2": 18,
                "h1": 1_111_111,
                "h2": "2222222",
                "h3": "3333333",
                "h4": "4444444",
                "i1": "<b 0xc0ffee>",
                "random-trailers": true,
            },
        }));
        let awg_err = convert_err(awg_proxy.clone(), SingboxVariant::Upstream);
        assert!(awg_err.contains("--variant hiddify"));

        let awg = convert_one(awg_proxy, SingboxVariant::Hiddify);
        assert_eq!(awg.endpoints[0]["type"], "awg");
        assert_eq!(
            awg.endpoints[0]["awg"],
            json!({
                "jc": 4,
                "jmin": 40,
                "jmax": 70,
                "s1": 15,
                "s2": 18,
                "h1": "1111111",
                "h2": "2222222",
                "h3": "3333333",
                "h4": "4444444",
                "i1": "<b 0xc0ffee>",
                "random_trailers": true,
            })
        );
        assert_eq!(awg.endpoints[0]["peers"][0]["preshared_key"], "cHNr");
        assert!(awg.endpoints[0]["peers"][0].get("pre_shared_key").is_none());

        let empty_awg = make_wireguard(json!({ "amnezia-wg-option": {} }));
        assert_eq!(
            convert_one(empty_awg.clone(), SingboxVariant::Upstream).endpoints[0]["type"],
            "wireguard"
        );
        assert_eq!(
            convert_one(empty_awg, SingboxVariant::Hiddify).endpoints[0]["type"],
            "wireguard"
        );
    }

    #[test]
    fn mieru_conversions_and_validation() {
        assert!(
            convert_err(
                make_mieru(json!({ "port": 8443 })),
                SingboxVariant::Upstream
            )
            .contains("unsupported proxy type \"mieru\"")
        );

        let single = convert_one(make_mieru(json!({ "port": 8443 })), SingboxVariant::Hiddify);
        assert_eq!(
            single.outbounds[0],
            json!({
                "type": "mieru",
                "tag": "mieru-01",
                "server": "203.0.113.10",
                "portBindings": [{ "protocol": "TCP", "port": 8443 }],
                "username": "alice",
                "password": "secret",
            })
        );
        assert!(single.outbounds[0].get("server_port").is_none());

        let ranged = convert_one(
            make_mieru(json!({
                "transport": "udp",
                "port-range": "2012-2022",
                "dialer-proxy": "relay",
                "multiplexing": "MULTIPLEXING_LOW",
                "handshake-mode": "HANDSHAKE_NO_WAIT",
                "udp": false,
            })),
            SingboxVariant::Hiddify,
        );
        assert_eq!(ranged.outbounds[0]["detour"], "relay");
        assert_eq!(ranged.outbounds[0]["network"], "tcp");
        assert_eq!(
            ranged.outbounds[0]["portBindings"],
            json!([{ "protocol": "UDP", "portRange": "2012-2022" }])
        );
        assert_eq!(ranged.outbounds[0]["multiplexing"], "MULTIPLEXING_LOW");
        assert_eq!(ranged.outbounds[0]["handshake_mode"], "HANDSHAKE_NO_WAIT");

        let invalid = [
            (json!({}), "exactly one of \"port\" or \"port-range\""),
            (
                json!({ "port": 8443, "port-range": "2012-2022" }),
                "exactly one of \"port\" or \"port-range\"",
            ),
            (
                json!({ "port-range": "2022-2012" }),
                "invalid mieru port-range",
            ),
            (json!({ "port-range": "0-100" }), "invalid mieru port-range"),
            (json!({ "port-range": "abc" }), "invalid mieru port-range"),
            (
                json!({ "port": 8443, "transport": "quic" }),
                "mieru transport must be TCP or UDP",
            ),
            (
                json!({ "port": 8443, "multiplexing": "MULTIPLEXING_OFF" }),
                "mieru multiplexing \"MULTIPLEXING_OFF\"",
            ),
            (
                json!({ "port": 8443, "handshake-mode": "FAST" }),
                "mieru handshake-mode \"FAST\"",
            ),
        ];
        for (overrides, expected) in invalid {
            let err = convert_err(make_mieru(overrides), SingboxVariant::Hiddify);
            assert!(err.contains(expected), "expected {expected:?} in {err:?}");
        }
    }

    #[test]
    fn sudoku_conversions_and_precedence() {
        assert!(
            convert_err(make_sudoku(json!({})), SingboxVariant::Upstream)
                .contains("unsupported proxy type \"sudoku\"")
        );

        let default_mask = convert_one(
            make_sudoku(json!({ "udp": false })),
            SingboxVariant::Hiddify,
        );
        assert!(default_mask.outbounds[0].get("http_mask").is_none());
        assert!(default_mask.outbounds[0].get("network").is_none());

        for overrides in [
            json!({ "http-mask": false }),
            json!({ "http-mask": true, "httpmask": { "disable": true } }),
        ] {
            let disabled = convert_one(make_sudoku(overrides), SingboxVariant::Hiddify);
            assert_eq!(
                disabled.outbounds[0]["http_mask"],
                json!({ "enabled": false })
            );
        }

        let nested = convert_one(
            make_sudoku(json!({
                "sni": "cdn.example.com",
                "http-mask-mode": "stream",
                "http-mask-tls": false,
                "http-mask-host": "flat.example.com",
                "path-root": "flat",
                "multiplex": "off",
                "http-mask-multiplex": "auto",
                "httpmask": {
                    "disable": false,
                    "mode": "ws",
                    "tls": true,
                    "host": "nested.example.com",
                    "path-root": "nested",
                    "multiplex": "on",
                },
            })),
            SingboxVariant::Hiddify,
        );
        assert_eq!(nested.outbounds[0]["multiplex"], "on");
        assert_eq!(
            nested.outbounds[0]["http_mask"],
            json!({
                "enabled": true,
                "mode": "ws",
                "host": "nested.example.com",
                "path_root": "nested",
                "tls": { "enabled": true, "server_name": "cdn.example.com" },
            })
        );

        let flat = convert_one(
            make_sudoku(json!({
                "aead-method": "aes-128-gcm",
                "padding-min": 5,
                "padding-max": 20,
                "table-type": "prefer_ascii",
                "enable-pure-downlink": false,
                "custom-table": "xpxvvpvv",
                "multiplex": "off",
                "http-mask-multiplex": "auto",
                "http-mask-mode": "poll",
                "http-mask-tls": true,
            })),
            SingboxVariant::Hiddify,
        );
        assert_eq!(flat.outbounds[0]["aead_method"], "aes-128-gcm");
        assert_eq!(flat.outbounds[0]["padding_min"], 5);
        assert_eq!(flat.outbounds[0]["padding_max"], 20);
        assert_eq!(flat.outbounds[0]["table_type"], "prefer_ascii");
        assert_eq!(flat.outbounds[0]["enable_pure_downlink"], false);
        assert_eq!(flat.outbounds[0]["custom_table"], "xpxvvpvv");
        assert_eq!(flat.outbounds[0]["multiplex"], "auto");
        assert_eq!(
            flat.outbounds[0]["http_mask"],
            json!({ "enabled": true, "mode": "poll", "tls": { "enabled": true } })
        );
    }

    #[test]
    fn shadowquic_and_trusttunnel_conversions() {
        assert!(
            convert_err(make_shadowquic(json!({})), SingboxVariant::Upstream)
                .contains("unsupported proxy type \"shadowquic\"")
        );
        let sq = convert_one(
            make_shadowquic(json!({
                "sni": "www.example.com",
                "alpn": ["h3"],
                "udp-over-stream": true,
                "zero-rtt": true,
                "congestion-controller": "reno",
                "udp": false,
            })),
            SingboxVariant::Hiddify,
        );
        assert_eq!(
            sq.outbounds[0],
            json!({
                "type": "shadowquic",
                "tag": "sq-01",
                "server": "203.0.113.10",
                "server_port": 443,
                "network": "tcp",
                "username": "alice",
                "password": "secret",
                "server_name": "www.example.com",
                "alpn": ["h3"],
                "congestion_control": "new_reno",
                "udp_over_stream": true,
                "zero_rtt_handshake": true,
            })
        );
        let sq_err = convert_err(
            make_shadowquic(json!({ "congestion-controller": "bbr3" })),
            SingboxVariant::Hiddify,
        );
        assert!(sq_err.contains("shadowquic congestion-controller \"bbr3\""));

        assert!(
            convert_err(make_trusttunnel(json!({})), SingboxVariant::Upstream)
                .contains("unsupported proxy type \"trusttunnel\"")
        );
        let tt = convert_one(
            make_trusttunnel(json!({
                "sni": "vpn.example.com",
                "skip-cert-verify": true,
                "udp": false,
                "quic": true,
                "health-check": true,
                "congestion-controller": "reno",
                "client-fingerprint": "chrome",
            })),
            SingboxVariant::Hiddify,
        );
        assert_eq!(
            tt.outbounds[0],
            json!({
                "type": "trusttunnel",
                "tag": "tt-01",
                "server": "vpn.example.com",
                "server_port": 443,
                "username": "alice",
                "password": "secret",
                "health_check": true,
                "quic": true,
                "quic_congestion_control": "reno",
                "tls": {
                    "enabled": true,
                    "server_name": "vpn.example.com",
                    "insecure": true,
                    "utls": { "enabled": true, "fingerprint": "chrome" },
                },
            })
        );
        assert!(tt.outbounds[0].get("network").is_none());
    }

    #[test]
    fn masque_conversions_and_validation() {
        assert!(
            convert_err(make_masque(json!({})), SingboxVariant::Upstream)
                .contains("unsupported proxy type \"masque\"")
        );

        let v4 = convert_one(
            make_masque(json!({
                "public-key": "pub-key-b64",
                "ip": "172.16.0.2/32",
                "ipv6": "2606:4700:110:8a36::2/128",
                "sni": "consumer-masque.cloudflareclient.com",
                "mtu": 1280,
                "skip-cert-verify": true,
            })),
            SingboxVariant::Hiddify,
        );
        assert_eq!(
            v4.outbounds[0],
            json!({
                "type": "masque",
                "tag": "masque-01",
                "vhttp": "h3",
                "server_name": "consumer-masque.cloudflareclient.com",
                "mtu": 1280,
                "tls": { "insecure": true },
                "device": {
                    "private_key": "priv-key-b64",
                    "endpoint_public_key": "pub-key-b64",
                    "ipv4": "172.16.0.2",
                    "ipv6": "2606:4700:110:8a36::2",
                    "endpoint_v4": "162.159.198.2:443",
                },
            })
        );
        assert!(v4.outbounds[0].get("server").is_none());
        assert!(v4.outbounds[0].get("network").is_none());

        let h2 = convert_one(
            make_masque(json!({ "network": "h2" })),
            SingboxVariant::Hiddify,
        );
        assert_eq!(h2.outbounds[0]["vhttp"], "h2");
        assert_eq!(
            h2.outbounds[0]["device"]["endpoint_v4"],
            "162.159.198.2:443"
        );
        assert_eq!(
            h2.outbounds[0]["device"]["endpoint_h2_v4"],
            "162.159.198.2:443"
        );

        let v6 = convert_one(
            make_masque(json!({ "server": "[2606:4700:103::2]", "network": "h2" })),
            SingboxVariant::Hiddify,
        );
        assert_eq!(v6.outbounds[0]["use_ipv6"], true);
        assert_eq!(
            v6.outbounds[0]["device"]["endpoint_v6"],
            "[2606:4700:103::2]:443"
        );
        assert_eq!(
            v6.outbounds[0]["device"]["endpoint_h2_v6"],
            "[2606:4700:103::2]:443"
        );

        let invalid = [
            (
                json!({ "server": "engage.cloudflareclient.com" }),
                "requires an IP address",
            ),
            (
                json!({ "ip": null, "ipv6": null }),
                "requires \"ip\" or \"ipv6\"",
            ),
            (json!({ "ip": "not-an-ip" }), "invalid MASQUE IPv4 address"),
            (
                json!({ "ipv6": "172.16.0.2" }),
                "invalid MASQUE IPv6 address",
            ),
            (
                json!({ "network": "h3-l4proxy" }),
                "MASQUE network \"h3-l4proxy\"",
            ),
        ];
        for (overrides, expected) in invalid {
            let err = convert_err(make_masque(overrides), SingboxVariant::Hiddify);
            assert!(err.contains(expected), "expected {expected:?} in {err:?}");
        }
    }

    #[test]
    fn vless_and_wireguard_optional_nulls_convert_as_unset() {
        let vless_xhttp = convert_one(
            json!({
                "name": "vless-null-xhttp",
                "server": "1.2.3.4",
                "port": 443,
                "type": "vless",
                "uuid": "b831381d-678a-4521-a398-a97113b03679",
                "network": "xhttp",
                "tls": false,
                "flow": null,
                "reality-opts": null,
                "ech-opts": null,
                "smux": null,
                "xhttp-opts": {
                    "mode": "packet-up",
                    "x-padding-bytes": null,
                    "uplink-chunk-size": null,
                    "download-settings": {
                        "server": "down.example.com",
                        "reality-opts": null,
                        "ech-opts": null,
                    },
                },
            }),
            SingboxVariant::Hiddify,
        );
        assert!(vless_xhttp.outbounds[0].get("flow").is_none());
        assert!(vless_xhttp.outbounds[0].get("tls").is_none());
        assert!(vless_xhttp.outbounds[0].get("multiplex").is_none());
        assert!(
            vless_xhttp.outbounds[0]["transport"]["download"]
                .get("tls")
                .is_none()
        );

        let vless_reality_nulls = convert_one(
            json!({
                "name": "vless-reality-null",
                "server": "1.2.3.4",
                "port": 443,
                "type": "vless",
                "uuid": "b831381d-678a-4521-a398-a97113b03679",
                "network": "xhttp",
                "reality-opts": { "public-key": "pk-test", "short-id": null },
                "xhttp-opts": {
                    "mode": "packet-up",
                    "download-settings": {
                        "server": "down.example.com",
                        "reality-opts": null,
                        "ech-opts": null,
                    },
                },
            }),
            SingboxVariant::Hiddify,
        );
        assert_eq!(
            vless_reality_nulls.outbounds[0]["tls"]["reality"],
            json!({ "enabled": true, "public_key": "pk-test" })
        );
        assert_eq!(
            vless_reality_nulls.outbounds[0]["transport"]["download"]["tls"]["reality"],
            json!({ "enabled": true, "public_key": "pk-test" })
        );

        let wg_nulls = convert_one(
            json!({
                "type": "wireguard",
                "name": "wg-null",
                "private-key": "cHJpdmF0ZS1rZXk=",
                "ip": "10.0.0.2",
                "server": "1.2.3.4",
                "port": 51820,
                "public-key": "cHVibGljLWtleQ==",
                "reserved": null,
                "peers": null,
            }),
            SingboxVariant::Upstream,
        );
        let wg_peers = wg_nulls.endpoints[0]["peers"].as_array().unwrap();
        assert_eq!(wg_peers.len(), 1);
        assert_eq!(wg_peers[0]["public_key"], "cHVibGljLWtleQ==");
        assert!(wg_peers[0].get("reserved").is_none());
    }

    #[test]
    fn http_header_nulls_ss_snell_and_required_null_validation() {
        for network in ["http", "xhttp"] {
            let err = convert_err(
                json!({
                    "name": "vless-null-http-header",
                    "server": "1.2.3.4",
                    "port": 443,
                    "type": "vless",
                    "uuid": "b831381d-678a-4521-a398-a97113b03679",
                    "network": network,
                    "http-opts": { "headers": { "X-Null": null } },
                }),
                SingboxVariant::Hiddify,
            );
            assert_eq!(err, "http-opts.headers.X-Null: expected array");
        }
        let null_headers = convert_one(
            json!({
                "name": "vless-null-http-headers-map",
                "server": "1.2.3.4",
                "port": 443,
                "type": "vless",
                "uuid": "b831381d-678a-4521-a398-a97113b03679",
                "network": "http",
                "http-opts": { "headers": null },
            }),
            SingboxVariant::Upstream,
        );
        assert_eq!(
            null_headers.outbounds[0]["transport"],
            json!({ "type": "http" })
        );

        let ss_nulls = convert_one(
            json!({
                "type": "ss",
                "name": "ss-null",
                "server": "1.2.3.4",
                "port": 8388,
                "cipher": "aes-256-gcm",
                "password": "pw",
                "smux": null,
                "udp-over-tcp": true,
                "udp-over-tcp-version": null,
            }),
            SingboxVariant::Upstream,
        );
        assert_eq!(
            ss_nulls.outbounds[0]["udp_over_tcp"],
            json!({ "enabled": true })
        );
        assert!(ss_nulls.outbounds[0].get("multiplex").is_none());

        let ss_stls_null_ver = convert_one(
            json!({
                "type": "ss",
                "name": "ss-stls-null-ver",
                "server": "1.2.3.4",
                "port": 443,
                "cipher": "aes-256-gcm",
                "password": "pw",
                "plugin": "shadow-tls",
                "plugin-opts": { "version": null },
            }),
            SingboxVariant::Upstream,
        );
        assert_eq!(ss_stls_null_ver.outbounds[1]["version"], json!(1));

        let snell_null_ver = convert_err(
            json!({
                "type": "snell",
                "name": "snell-null-ver",
                "server": "1.2.3.4",
                "port": 443,
                "psk": "secret",
                "version": null,
            }),
            SingboxVariant::Upstream,
        );
        assert!(snell_null_ver.contains("uses version 1"));

        for (field, expected) in [
            ("uuid", "uuid: missing required string"),
            ("port", "port: missing required number"),
            ("alterId", "alterId: expected number"),
        ] {
            let mut vmess = as_object(make_vmess(json!({})));
            vmess.insert(field.to_owned(), Value::Null);
            assert_eq!(
                convert_err(Value::Object(vmess), SingboxVariant::Upstream),
                expected
            );
        }
    }
}
