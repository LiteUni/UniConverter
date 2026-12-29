//! Integration tests ported from `tests/converters/common/{dial,multiplex,tls,transport}.test.ts`.

#[cfg(test)]
mod tests {
    use clash2sing_box_core::common::{self, dial, multiplex, tls, transport};
    use clash2sing_box_core::options::SingboxVariant;
    use clash2sing_box_core::protocols;
    use serde_json::{Map, Value, json};

    const HEX_DIGEST: &str = "7EA15B96CE1E4D4C76CBF48EE86EA7CCA09653BE4E982C054C56DA347B0B9738";
    const COLON_DIGEST: &str = "7E:A1:5B:96:CE:1E:4D:4C:76:CB:F4:8E:E8:6E:A7:CC:A0:96:53:BE:4E:98:2C:05:4C:56:DA:34:7B:0B:97:38";
    const BASE64_DIGEST: &str = "fqFbls4eTUx2y/SO6G6nzKCWU75OmCwFTFbaNHsLlzg=";

    fn as_map(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            other => panic!("expected object, got {other}"),
        }
    }

    fn convert_one(value: Value) -> Value {
        let converted = protocols::convert_proxy(&as_map(value), SingboxVariant::Upstream).unwrap();
        converted
            .outbounds
            .into_iter()
            .next()
            .or_else(|| converted.endpoints.into_iter().next())
            .unwrap()
    }

    fn make_tls_proxy(overrides: Value) -> Map<String, Value> {
        let mut base = as_map(json!({
            "name": "test",
            "server": "example.com",
            "port": 443,
        }));
        for (key, value) in as_map(overrides) {
            base.insert(key, value);
        }
        base
    }

    fn make_transport_proxy(overrides: Value) -> Map<String, Value> {
        let mut base = as_map(json!({
            "name": "test",
            "server": "example.com",
            "port": 443,
            "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        }));
        for (key, value) in as_map(overrides) {
            base.insert(key, value);
        }
        base
    }

    // --- dial.test.ts ---

    #[test]
    fn dial_maps_every_mihomo_option_without_network() {
        let proxy = as_map(json!({
            "udp": false,
            "tfo": true,
            "mptcp": true,
            "interface-name": "utun0",
            "routing-mark": 255,
            "dialer-proxy": "upstream",
        }));
        let mut out = Map::new();
        dial::insert_dial_fields(&mut out, &proxy).unwrap();
        assert_eq!(
            Value::Object(out.clone()),
            json!({
                "detour": "upstream",
                "bind_interface": "utun0",
                "routing_mark": 255,
                "tcp_fast_open": true,
                "tcp_multi_path": true,
            })
        );
        assert!(!out.contains_key("network"));
    }

    #[test]
    fn dial_narrows_network_only_when_udp_is_false() {
        assert_eq!(
            dial::convert_network(&as_map(json!({ "udp": false }))).unwrap(),
            Some("tcp")
        );
        assert_eq!(
            dial::convert_network(&as_map(json!({ "udp": true }))).unwrap(),
            None
        );
        assert_eq!(dial::convert_network(&as_map(json!({}))).unwrap(), None);
    }

    #[test]
    fn network_is_emitted_only_where_singbox_accepts_it() {
        // VLESS is handled by ext_protocols and tested in protocols_ext once merged.
        for mut proxy in [
            json!({ "type": "socks5", "name": "p", "server": "1.2.3.4", "port": 1080 }),
            json!({ "type": "tuic", "name": "p", "server": "1.2.3.4", "port": 443, "uuid": "u" }),
        ] {
            proxy["udp"] = json!(false);
            assert_eq!(convert_one(proxy)["network"], json!("tcp"));
        }

        for mut proxy in [
            json!({ "type": "http", "name": "p", "server": "1.2.3.4", "port": 8080 }),
            json!({ "type": "ssh", "name": "p", "server": "1.2.3.4", "port": 22, "username": "root" }),
            json!({ "type": "anytls", "name": "p", "server": "1.2.3.4", "port": 443, "password": "pw" }),
            json!({ "type": "direct", "name": "p" }),
        ] {
            proxy["udp"] = json!(false);
            assert!(convert_one(proxy).get("network").is_none());
        }
    }

    #[test]
    fn dial_fields_reach_standard_protocols() {
        // VLESS is handled by ext_protocols and tested there once merged.
        for mut proxy in [
            json!({ "type": "tuic", "name": "t", "server": "1.2.3.4", "port": 443, "uuid": "u" }),
            json!({ "type": "ssh", "name": "s", "server": "1.2.3.4", "port": 22, "username": "root" }),
        ] {
            proxy["tfo"] = json!(true);
            proxy["mptcp"] = json!(true);
            proxy["interface-name"] = json!("utun0");
            proxy["routing-mark"] = json!(255);
            proxy["dialer-proxy"] = json!("upstream");

            let out = convert_one(proxy);
            assert_eq!(out["tcp_fast_open"], json!(true));
            assert_eq!(out["tcp_multi_path"], json!(true));
            assert_eq!(out["bind_interface"], json!("utun0"));
            assert_eq!(out["routing_mark"], json!(255));
            assert_eq!(out["detour"], json!("upstream"));
        }
    }

    // --- multiplex.test.ts ---

    #[test]
    fn multiplex_maps_smux_and_brutal_and_drops_mihomo_only_fields() {
        let smux = json!({
            "enabled": true,
            "protocol": "yamux",
            "max-connections": 4,
            "min-streams": 8,
            "max-streams": 16,
            "padding": true,
        });
        assert_eq!(
            multiplex::convert_multiplex(Some(&smux)).unwrap(),
            Some(json!({
                "enabled": true,
                "protocol": "yamux",
                "max_connections": 4,
                "min_streams": 8,
                "max_streams": 16,
                "padding": true,
            }))
        );

        let brutal = json!({
            "enabled": true,
            "brutal-opts": { "enabled": true, "up": 50, "down": 100 },
        });
        assert_eq!(
            multiplex::convert_multiplex(Some(&brutal))
                .unwrap()
                .unwrap()["brutal"],
            json!({ "enabled": true, "up_mbps": 50, "down_mbps": 100 })
        );

        let dropped = json!({ "enabled": true, "statistic": true, "only-tcp": true });
        assert_eq!(
            multiplex::convert_multiplex(Some(&dropped)).unwrap(),
            Some(json!({ "enabled": true }))
        );

        assert_eq!(multiplex::convert_multiplex(None).unwrap(), None);
        assert_eq!(
            multiplex::convert_multiplex(Some(&json!({ "enabled": false }))).unwrap(),
            None
        );
        assert_eq!(
            multiplex::convert_multiplex(Some(&json!({}))).unwrap(),
            None
        );
    }

    #[test]
    fn multiplex_reaches_shadowsocks_and_trojan() {
        let smux = json!({ "enabled": true, "protocol": "h2mux", "max-connections": 4 });
        let expected = json!({ "enabled": true, "protocol": "h2mux", "max_connections": 4 });

        let ss = convert_one(json!({
            "type": "ss",
            "name": "s",
            "server": "1.2.3.4",
            "port": 1,
            "cipher": "aes-256-gcm",
            "password": "p",
            "smux": smux,
        }));
        assert_eq!(ss["multiplex"], expected);

        let trojan = convert_one(json!({
            "type": "trojan",
            "name": "t",
            "server": "1.2.3.4",
            "port": 443,
            "password": "p",
            "smux": smux,
        }));
        assert_eq!(trojan["multiplex"], expected);
    }

    // --- tls.test.ts ---

    #[test]
    fn tls_converts_minimal_and_individual_fields() {
        assert_eq!(
            tls::convert_tls(&make_tls_proxy(json!({}))).unwrap(),
            json!({ "enabled": true })
        );
        assert_eq!(
            tls::convert_tls(&make_tls_proxy(json!({ "alpn": ["h2", "http/1.1"] }))).unwrap(),
            json!({ "enabled": true, "alpn": ["h2", "http/1.1"] })
        );
        assert_eq!(
            tls::convert_tls(&make_tls_proxy(
                json!({ "servername": "custom.example.com" })
            ))
            .unwrap(),
            json!({ "enabled": true, "server_name": "custom.example.com" })
        );
        assert_eq!(
            tls::convert_tls(&make_tls_proxy(json!({ "sni": "sni.example.com" }))).unwrap(),
            json!({ "enabled": true, "server_name": "sni.example.com" })
        );
        assert_eq!(
            tls::convert_tls(&make_tls_proxy(json!({
                "servername": "servername.example.com",
                "sni": "sni.example.com",
            })))
            .unwrap(),
            json!({ "enabled": true, "server_name": "sni.example.com" })
        );
        assert_eq!(
            tls::convert_tls(&make_tls_proxy(json!({ "skip-cert-verify": true }))).unwrap(),
            json!({ "enabled": true, "insecure": true })
        );
        let skip_false =
            tls::convert_tls(&make_tls_proxy(json!({ "skip-cert-verify": false }))).unwrap();
        assert_eq!(skip_false, json!({ "enabled": true }));
        assert!(skip_false.get("insecure").is_none());
    }

    #[test]
    fn tls_handles_mutual_tls_fingerprint_utls_and_ech() {
        assert_eq!(
            tls::convert_tls(&make_tls_proxy(json!({
                "certificate": "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
                "private-key": "-----BEGIN PRIVATE KEY-----\nxyz\n-----END PRIVATE KEY-----",
            })))
            .unwrap(),
            json!({
                "enabled": true,
                "client_certificate": ["-----BEGIN CERTIFICATE-----", "abc", "-----END CERTIFICATE-----"],
                "client_key": ["-----BEGIN PRIVATE KEY-----", "xyz", "-----END PRIVATE KEY-----"],
            })
        );
        assert_eq!(
            tls::convert_tls(&make_tls_proxy(json!({ "certificate": "cert" }))).unwrap(),
            json!({ "enabled": true })
        );
        assert_eq!(
            tls::convert_tls(&make_tls_proxy(json!({ "private-key": "key" }))).unwrap(),
            json!({ "enabled": true })
        );
        assert_eq!(
            tls::convert_tls(&make_tls_proxy(json!({ "fingerprint": HEX_DIGEST }))).unwrap(),
            json!({ "enabled": true, "certificate_sha256": [BASE64_DIGEST] })
        );
        assert_eq!(
            tls::convert_tls(&make_tls_proxy(json!({ "client-fingerprint": "chrome" }))).unwrap(),
            json!({ "enabled": true, "utls": { "enabled": true, "fingerprint": "chrome" } })
        );
        assert_eq!(
            tls::convert_tls(&make_tls_proxy(json!({
                "ech-opts": { "enable": true, "config": "AEX+DQ==" },
            })))
            .unwrap(),
            json!({
                "enabled": true,
                "ech": {
                    "enabled": true,
                    "config": ["-----BEGIN ECH CONFIGS-----", "AEX+DQ==", "-----END ECH CONFIGS-----"],
                },
            })
        );
        assert_eq!(
            tls::convert_tls(&make_tls_proxy(json!({
                "alpn": ["h2"],
                "sni": "full.example.com",
                "skip-cert-verify": true,
                "client-fingerprint": "chrome",
                "certificate": "cert",
                "private-key": "key",
            })))
            .unwrap(),
            json!({
                "enabled": true,
                "alpn": ["h2"],
                "server_name": "full.example.com",
                "insecure": true,
                "client_certificate": ["cert"],
                "client_key": ["key"],
                "utls": { "enabled": true, "fingerprint": "chrome" },
            })
        );
    }

    #[test]
    fn certificate_sha256_accepts_hex_variants_and_rejects_invalid_inputs() {
        for input in [
            HEX_DIGEST,
            COLON_DIGEST,
            &HEX_DIGEST.to_lowercase(),
            &format!("  {HEX_DIGEST}  "),
        ] {
            assert_eq!(
                tls::certificate_sha256(input),
                Some(vec![BASE64_DIGEST.to_owned()])
            );
        }
        for invalid in [
            "chrome",
            "7EA15B96",
            &format!("{HEX_DIGEST}AA"),
            &HEX_DIGEST.replace("7E", "ZZ"),
            BASE64_DIGEST,
        ] {
            assert_eq!(tls::certificate_sha256(invalid), None);
        }
    }

    // --- transport.test.ts ---

    #[test]
    fn transport_converts_all_v2ray_blocks_and_empty_variants() {
        assert_eq!(
            transport::convert_transport(&make_transport_proxy(json!({}))).unwrap(),
            None
        );

        assert_eq!(
            transport::convert_transport(&make_transport_proxy(json!({
                "http-opts": {
                    "path": ["/path1", "/path2"],
                    "method": "PUT",
                    "headers": {
                        "X-Custom": ["value1"],
                        "Host": ["host.example.com"],
                    },
                }
            })))
            .unwrap(),
            Some(json!({
                "type": "http",
                "path": "/path1",
                "method": "PUT",
                "headers": {
                    "X-Custom": "value1",
                    "Host": "host.example.com",
                },
            }))
        );
        assert_eq!(
            transport::convert_transport(&make_transport_proxy(json!({ "http-opts": {} })))
                .unwrap(),
            Some(json!({ "type": "http" }))
        );

        assert_eq!(
            transport::convert_transport(&make_transport_proxy(json!({
                "h2-opts": { "host": ["h2.example.com"], "path": "/h2path" },
            })))
            .unwrap(),
            Some(json!({ "type": "http", "host": ["h2.example.com"], "path": "/h2path" }))
        );
        assert_eq!(
            transport::convert_transport(&make_transport_proxy(json!({ "h2-opts": {} }))).unwrap(),
            Some(json!({ "type": "http" }))
        );

        assert_eq!(
            transport::convert_transport(&make_transport_proxy(json!({
                "ws-opts": {
                    "path": "/wspath",
                    "headers": { "Host": "ws.example.com" },
                    "max-early-data": 2048,
                    "early-data-header-name": "Sec-WebSocket-Protocol",
                }
            })))
            .unwrap(),
            Some(json!({
                "type": "ws",
                "path": "/wspath",
                "headers": { "Host": "ws.example.com" },
                "max_early_data": 2048,
                "early_data_header_name": "Sec-WebSocket-Protocol",
            }))
        );
        assert_eq!(
            transport::convert_transport(&make_transport_proxy(json!({ "ws-opts": {} }))).unwrap(),
            Some(json!({ "type": "ws" }))
        );

        assert_eq!(
            transport::convert_transport(&make_transport_proxy(json!({
                "ws-opts": {
                    "path": "/upgrade",
                    "headers": { "Host": "upgrade.example.com" },
                    "v2ray-http-upgrade": true,
                }
            })))
            .unwrap(),
            Some(json!({
                "type": "httpupgrade",
                "path": "/upgrade",
                "headers": { "Host": "upgrade.example.com" },
            }))
        );
        assert_eq!(
            transport::convert_transport(&make_transport_proxy(json!({
                "ws-opts": { "v2ray-http-upgrade": true },
            })))
            .unwrap(),
            Some(json!({ "type": "httpupgrade" }))
        );

        assert_eq!(
            transport::convert_transport(&make_transport_proxy(json!({
                "grpc-opts": { "grpc-service-name": "my.grpc.service" },
            })))
            .unwrap(),
            Some(json!({ "type": "grpc", "service_name": "my.grpc.service" }))
        );
        assert_eq!(
            transport::convert_transport(&make_transport_proxy(json!({ "grpc-opts": {} })))
                .unwrap(),
            Some(json!({ "type": "grpc" }))
        );
    }

    #[test]
    fn optional_helpers_treat_null_as_absent_while_required_reject_null() {
        let map = as_map(json!({
            "num": null,
            "str": null,
            "flag": null,
            "obj": null,
            "arr": null,
            "smap": null,
        }));
        assert_eq!(common::optional_number(&map, "num", "num").unwrap(), None);
        assert_eq!(common::optional_str(&map, "str", "str").unwrap(), None);
        assert_eq!(common::optional_bool(&map, "flag", "flag").unwrap(), None);
        assert_eq!(common::optional_object(&map, "obj", "obj").unwrap(), None);
        assert_eq!(
            common::optional_string_array(&map, "arr", "arr").unwrap(),
            None
        );
        assert_eq!(
            common::optional_string_map(&map, "smap", "smap").unwrap(),
            None
        );
        assert_eq!(
            multiplex::convert_multiplex(Some(&Value::Null)).unwrap(),
            None
        );

        assert_eq!(
            common::required_str(&map, "str", "str")
                .unwrap_err()
                .to_string(),
            "str: missing required string"
        );
        assert_eq!(
            common::required_bool(&map, "flag", "flag")
                .unwrap_err()
                .to_string(),
            "flag: missing required boolean"
        );
    }
}
