//! Tests for YAML parsing, Clash string preservation, anchors/aliases, and `DoS` limits.

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use clash2sing_box_core::protocols::{self, ext_protocols, std_protocols};
    use clash2sing_box_core::yaml::{parse_document, parse_yaml};
    use serde_json::{Value, json};

    #[test]
    fn preserves_unquoted_vless_reality_short_ids() {
        for short_id in ["285e9206", "285e10", "01234567", "0x12ab", "12345678"] {
            let yaml = format!(
                "proxies:\n  - name: vless-node\n    type: vless\n    server: 1.2.3.4\n    port: 443\n    uuid: 393ec976-a143-4a2f-a168-0631019d72fe\n    tls: true\n    servername: example.com\n    flow: xtls-rprx-vision\n    reality-opts:\n      public-key: b6Wt3vFPzVXXDLzDbwwx5lns9FXowjMk9pZDa2o6ayI\n      short-id: {short_id}\n"
            );
            let parsed = parse_yaml(&yaml).unwrap();
            assert_eq!(
                parsed["proxies"][0]["reality-opts"]["short-id"],
                json!(short_id),
                "short-id {short_id} should stay a string"
            );
        }
    }

    #[test]
    fn preserves_overflowing_scientific_floats_without_schema() {
        let parsed = parse_yaml("a: 285e9206\nb: 285e999\nc: 12345678901234567890\n").unwrap();
        assert_eq!(
            parsed,
            json!({
                "a": "285e9206",
                "b": "285e999",
                "c": "12345678901234567890",
            })
        );
    }

    #[test]
    fn preserves_top_level_unquoted_numeric_bool_and_unsafe_int_strings() {
        let parsed = parse_yaml(
            "proxies:\n  - name: 12345\n    type: trojan\n    server: 1.2.3.4\n    port: 443\n    password: 001234\n  - name: bool-pass\n    type: trojan\n    server: 1.2.3.4\n    port: 443\n    password: true\n  - name: big-pass\n    type: trojan\n    server: 1.2.3.4\n    port: 443\n    password: 12345678901234567890\n",
        )
        .unwrap();
        assert_eq!(parsed["proxies"][0]["name"], json!("12345"));
        assert_eq!(parsed["proxies"][0]["port"], json!(443));
        assert_eq!(parsed["proxies"][0]["password"], json!("001234"));
        assert_eq!(parsed["proxies"][1]["password"], json!("true"));
        assert_eq!(
            parsed["proxies"][2]["password"],
            json!("12345678901234567890")
        );
    }

    #[test]
    fn preserves_hysteria2_up_down_and_ports_strings() {
        let parsed = parse_yaml(
            "proxies:\n  - name: hy2\n    type: hysteria2\n    server: 1.2.3.4\n    port: 443\n    password: pass\n    up: 100\n    down: 200\n    ports: 443\n",
        )
        .unwrap();
        assert_eq!(parsed["proxies"][0]["up"], json!("100"));
        assert_eq!(parsed["proxies"][0]["down"], json!("200"));
        assert_eq!(parsed["proxies"][0]["ports"], json!("443"));
    }

    #[test]
    fn preserves_strings_in_records_arrays_and_wireguard_unions() {
        let parsed = parse_yaml(
            "proxies:\n  - name: vless-ws\n    type: vless\n    server: 1.2.3.4\n    port: 443\n    uuid: 393ec976-a143-4a2f-a168-0631019d72fe\n    ws-opts:\n      path: /ws\n      headers:\n        0123: 0456\n    h2-opts:\n      host:\n        - 0123\n  - name: wg-b64\n    type: wireguard\n    server: 1.2.3.4\n    port: 51820\n    ip: 10.0.0.2\n    private-key: cHJpdmF0ZS1rZXk=\n    public-key: cHVibGljLWtleQ==\n    reserved: 0123\n  - name: wg-bytes\n    type: wireguard\n    server: 1.2.3.4\n    port: 51820\n    ip: 10.0.0.2\n    private-key: cHJpdmF0ZS1rZXk=\n    public-key: cHVibGljLWtleQ==\n    reserved: [1, 2, 3]\n",
        )
        .unwrap();
        assert_eq!(
            parsed["proxies"][0]["ws-opts"]["headers"],
            json!({ "0123": "0456" })
        );
        assert_eq!(parsed["proxies"][0]["h2-opts"]["host"], json!(["0123"]));
        assert_eq!(parsed["proxies"][1]["reserved"], json!("0123"));
        assert_eq!(parsed["proxies"][2]["reserved"], json!([1, 2, 3]));
    }

    #[test]
    fn preserves_base_string_fields_on_unknown_proxy_types_via_raw_shape() {
        let parsed = parse_yaml(
            "proxies:\n  - name: 007\n    type: zerotier\n    server: 1.2.3.4\n    port: 443\n",
        )
        .unwrap();
        assert_eq!(parsed["proxies"][0]["name"], json!("007"));
        assert_eq!(parsed["proxies"][0]["type"], json!("zerotier"));
        assert_eq!(parsed["proxies"][0]["port"], json!(443));
    }

    #[test]
    fn preserves_mieru_sudoku_and_amnezia_wg_option_strings() {
        let parsed = parse_yaml(
            "proxies:\n  - name: mieru-node\n    type: mieru\n    server: 1.2.3.4\n    port: 8443\n    transport: TCP\n    username: 001\n    password: 007\n  - name: sudoku-node\n    type: sudoku\n    server: 1.2.3.4\n    port: 8443\n    key: 0123\n  - name: awg-node\n    type: wireguard\n    private-key: cHJpdmF0ZS1rZXk=\n    public-key: cHVibGljLWtleQ==\n    ip: 10.0.0.2\n    amnezia-wg-option:\n      h1: 1111111\n      rekey-after-time: 120\n",
        )
        .unwrap();
        assert_eq!(parsed["proxies"][0]["username"], json!("001"));
        assert_eq!(parsed["proxies"][0]["password"], json!("007"));
        assert_eq!(parsed["proxies"][1]["key"], json!("0123"));
        assert_eq!(
            parsed["proxies"][2]["amnezia-wg-option"],
            json!({ "h1": "1111111", "rekey-after-time": "120" })
        );
    }

    #[test]
    fn keeps_numeric_bool_null_empty_tagged_and_non_finite_values_safe() {
        let parsed = parse_yaml(
            "proxies:\n  - name: invariants\n    type: vmess\n    server: 1.2.3.4\n    port: 443\n    uuid: 393ec976-a143-4a2f-a168-0631019d72fe\n    alterId: 0\n    cipher: auto\n    tls: true\n    extraInf: .inf\n    extraNegInf: -.inf\n    extraNan: .nan\n    reality-opts:\n      public-key: pubkey\n      short-id: null\n  - name: empty-and-tagged\n    type: vless\n    server: 1.2.3.4\n    port: 443\n    uuid: 393ec976-a143-4a2f-a168-0631019d72fe\n    reality-opts:\n      public-key: pubkey\n      short-id:\n  - name: explicit-int-tag\n    type: vless\n    server: 1.2.3.4\n    port: 443\n    uuid: 393ec976-a143-4a2f-a168-0631019d72fe\n    reality-opts:\n      public-key: pubkey\n      short-id: !!int 123\n",
        )
        .unwrap();
        assert_eq!(parsed["proxies"][0]["port"], json!(443));
        assert_eq!(parsed["proxies"][0]["alterId"], json!(0));
        assert_eq!(parsed["proxies"][0]["tls"], json!(true));
        assert_eq!(parsed["proxies"][0]["extraInf"], json!(".inf"));
        assert_eq!(parsed["proxies"][0]["extraNegInf"], json!("-.inf"));
        assert_eq!(parsed["proxies"][0]["extraNan"], json!(".nan"));
        assert_eq!(
            parsed["proxies"][0]["reality-opts"]["short-id"],
            Value::Null
        );
        assert_eq!(
            parsed["proxies"][1]["reality-opts"]["short-id"],
            Value::Null
        );
        assert_eq!(parsed["proxies"][2]["reality-opts"]["short-id"], json!(123));
    }

    #[test]
    fn handles_shared_map_and_scalar_aliases_across_field_types() {
        let parsed = parse_yaml(
            "x-ro: &ro\n  public-key: pubkey\n  short-id: 01234567\nproxies:\n  - name: aliased-map\n    type: vless\n    server: 1.2.3.4\n    port: &sharedPort 443\n    uuid: 393ec976-a143-4a2f-a168-0631019d72fe\n    reality-opts: *ro\n  - name: aliased-scalar\n    type: trojan\n    server: 1.2.3.4\n    port: *sharedPort\n    password: *sharedPort\n",
        )
        .unwrap();
        assert_eq!(parsed["proxies"][0]["port"], json!(443));
        assert_eq!(
            parsed["proxies"][0]["reality-opts"],
            json!({ "public-key": "pubkey", "short-id": "01234567" })
        );
        assert_eq!(parsed["proxies"][1]["port"], json!(443));
        assert_eq!(parsed["proxies"][1]["password"], json!("443"));
    }

    #[test]
    fn handles_yaml_merge_keys_with_explicit_precedence_and_shapes() {
        let parsed = parse_yaml(
            "base: &base\n  type: trojan\n  server: 1.2.3.4\n  port: 443\n  password: 001234\nextra: &extra\n  password: 009999\n  name: from-extra\nproxies:\n  - <<: [*base, *extra]\n    name: override\n  - name: explicit-first\n    password: 005678\n    <<: *base\n",
        )
        .unwrap();
        assert_eq!(parsed["proxies"][0]["name"], json!("override"));
        assert_eq!(parsed["proxies"][0]["password"], json!("001234"));
        assert_eq!(parsed["proxies"][1]["password"], json!("005678"));
        assert_eq!(parsed["proxies"][1]["port"], json!(443));
    }

    #[test]
    fn accepts_tab_indented_json_and_rejects_non_object_or_malformed_input() {
        let tab_json = "{\n\t\"proxies\": []\n}";
        assert_eq!(
            parse_document(tab_json, "tab.json").unwrap(),
            json!({ "proxies": [] })
        );

        assert!(
            parse_yaml("proxies: [unclosed").is_err(),
            "expected YAML error"
        );
        let err = parse_document("proxies: [unclosed", "bad.yaml").unwrap_err();
        assert!(
            err.to_string()
                .contains("Could not parse bad.yaml as JSON or YAML"),
            "unexpected error: {err}"
        );

        let non_obj = parse_document("- a\n- b\n", "list.yaml").unwrap_err();
        assert_eq!(
            non_obj.to_string(),
            "list.yaml does not contain a configuration object"
        );
    }

    #[test]
    fn rejects_cyclic_aliases_billion_laughs_and_deep_nesting() {
        let cyclic = "a: &a\n  self: *a\n";
        let err = parse_yaml(cyclic).unwrap_err();
        assert!(
            err.to_string().contains("cyclic YAML alias"),
            "unexpected error: {err}"
        );

        let merge_cycle = "a: &a\n  <<: *a\n";
        let err = parse_yaml(merge_cycle).unwrap_err();
        assert!(
            err.to_string().contains("cyclic YAML alias"),
            "unexpected error: {err}"
        );

        let mut bomb = String::from("l0: &l0 [x, x]\n");
        for level in 1..=25 {
            writeln!(
                bomb,
                "l{level}: &l{level} [*l{}, *l{}]",
                level - 1,
                level - 1
            )
            .unwrap();
        }
        let err = parse_yaml(&bomb).unwrap_err();
        assert!(
            err.to_string().contains("limit exceeded"),
            "unexpected error: {err}"
        );

        let deep = format!("{}{}", "[".repeat(80), "]".repeat(80));
        let err = parse_yaml(&deep).unwrap_err();
        assert!(
            err.to_string().contains("nesting depth limit exceeded"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_invalid_explicit_core_tags_and_multiple_documents() {
        let int_err = parse_yaml("a: !!int secret-value").unwrap_err();
        assert!(
            !int_err.to_string().contains("secret-value"),
            "error echoed scalar: {int_err}"
        );
        assert!(
            parse_yaml("a: !!bool maybe").is_err(),
            "expected !!bool error"
        );
        assert!(
            parse_yaml("a: !!null nope").is_err(),
            "expected !!null error"
        );
        assert!(
            parse_yaml("a: !!float nope").is_err(),
            "expected !!float error"
        );
        assert!(
            parse_yaml("---\na: 1\n---\nb: 2\n").is_err(),
            "expected multi-doc error"
        );
    }

    #[test]
    fn rejects_scalar_byte_amplification_tag_amplification_and_huge_json_arrays() {
        let big = "a".repeat(16 * 1024);
        let mut scalar_bomb = format!("s: &s \"{big}\"\narr:\n");
        for _ in 0..3000 {
            scalar_bomb.push_str("  - *s\n");
        }
        let err = parse_yaml(&scalar_bomb).unwrap_err();
        assert!(
            err.to_string().contains("expansion size limit exceeded"),
            "unexpected error: {err}"
        );

        let long_prefix = "x".repeat(300);
        let tag_bomb = format!("%TAG !p! tag:example.com/{long_prefix}/\n---\na: !p!t foo\n");
        let err = parse_yaml(&tag_bomb).unwrap_err();
        assert!(
            err.to_string().contains("tag length limit exceeded"),
            "unexpected error: {err}"
        );

        let mut big_json = String::from("{\"a\":[");
        for i in 0..205_000 {
            if i > 0 {
                big_json.push(',');
            }
            big_json.push('0');
        }
        big_json.push_str("]}");
        let err = parse_document(&big_json, "huge.json").unwrap_err();
        assert!(
            err.to_string().contains("JSON node count limit exceeded"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn registers_dedicated_field_shapes_for_all_17_upstream_and_22_hiddify_protocols() {
        const UPSTREAM_PROTOCOLS: &[&str] = &[
            "anytls",
            "direct",
            "reject",
            "http",
            "hysteria",
            "hysteria2",
            "ss",
            "snell",
            "socks5",
            "ssh",
            "trojan",
            "tuic",
            "tailscale",
            "openvpn",
            "vmess",
            "vless",
            "wireguard",
        ];
        const HIDDIFY_ONLY_PROTOCOLS: &[&str] =
            &["mieru", "sudoku", "shadowquic", "trusttunnel", "masque"];

        assert_eq!(UPSTREAM_PROTOCOLS.len(), 17);
        assert_eq!(UPSTREAM_PROTOCOLS.len() + HIDDIFY_ONLY_PROTOCOLS.len(), 22);

        for &proto in UPSTREAM_PROTOCOLS {
            assert!(
                std_protocols::supports_type(proto) ^ ext_protocols::supports_type(proto),
                "upstream protocol {proto} must belong to exactly one module"
            );
            assert!(
                std_protocols::field_shape(proto)
                    .or_else(|| ext_protocols::field_shape(proto))
                    .is_some(),
                "upstream protocol {proto} lacks a registered field shape"
            );
        }
        for &proto in HIDDIFY_ONLY_PROTOCOLS {
            assert!(
                ext_protocols::supports_type(proto) && !std_protocols::supports_type(proto),
                "hiddify protocol {proto} must belong to ext_protocols"
            );
            assert!(
                ext_protocols::field_shape(proto).is_some(),
                "hiddify protocol {proto} lacks a registered field shape"
            );
        }
        assert!(
            std_protocols::field_shape("zerotier").is_none()
                && ext_protocols::field_shape("zerotier").is_none()
        );
        assert!(
            protocols::clash_proxy_shape(Some("zerotier"))
                .field("udp-relay-mode")
                .is_some()
        );
    }

    #[test]
    fn parses_five_thousand_proxies_without_double_charging_node_budget() {
        let mut yaml = String::from("proxies:\n");
        for index in 0..5_000 {
            writeln!(
                yaml,
                "  - name: n{index}\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-256-gcm\n    password: pw"
            )
            .unwrap();
        }
        let parsed = parse_yaml(&yaml).expect("5,000 proxies should fit within MAX_NODES");
        assert_eq!(parsed["proxies"].as_array().unwrap().len(), 5_000);
    }

    #[test]
    fn rejects_duplicate_explicit_yaml_keys_and_normalizes_float_integers() {
        let dup_top = parse_yaml("proxies: []\nproxies: []\n").unwrap_err();
        assert!(
            dup_top.to_string().contains("duplicate YAML mapping key"),
            "unexpected error: {dup_top}"
        );
        let dup_field = parse_yaml("a: 1\na: 2\n").unwrap_err();
        assert!(
            dup_field.to_string().contains("duplicate YAML mapping key"),
            "unexpected error: {dup_field}"
        );

        let parsed = parse_yaml("port: 443.0\nfrac: 1.5\nneg_zero: -0.0\n").unwrap();
        assert!(parsed["port"].is_u64());
        assert_eq!(parsed["port"], json!(443));
        assert_eq!(parsed["frac"], json!(1.5));
        assert_eq!(parsed["neg_zero"], json!(0));
    }
}
