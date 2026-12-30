//! Clash emitters for `wireguard` (incl. `amnezia-wg-option`), `mieru`, `sudoku`, `shadowquic`, `trusttunnel`, and `masque`.

use serde_json::{Map, Number, Value};

use super::super::common;
use crate::formats;
use crate::ir::{
    self, AmneziaWgOptions, IrNode, MasqueProxy, MieruProxy, NaiveNetwork, NaiveProxy,
    ShadowQuicProxy, SudokuProxy, TrustTunnelProxy, WireGuardPeer, WireGuardProxy,
};

fn emit_reserved(out: &mut Map<String, Value>, reserved: Option<&[u8]>) {
    if let Some(bytes) = reserved
        && !bytes.is_empty()
    {
        out.insert(
            "reserved".to_owned(),
            Value::Array(
                bytes
                    .iter()
                    .map(|byte| Value::Number(Number::from(*byte)))
                    .collect(),
            ),
        );
    }
}

fn emit_awg(awg: &AmneziaWgOptions) -> Map<String, Value> {
    let mut obj = Map::new();
    common::insert_opt_u32(&mut obj, "jc", awg.jc);
    common::insert_opt_u32(&mut obj, "jmin", awg.jmin);
    common::insert_opt_u32(&mut obj, "jmax", awg.jmax);
    common::insert_opt_u32(&mut obj, "s1", awg.s1);
    common::insert_opt_u32(&mut obj, "s2", awg.s2);
    common::insert_opt_u32(&mut obj, "s3", awg.s3);
    common::insert_opt_u32(&mut obj, "s4", awg.s4);
    for (key, value) in [
        ("h1", awg.h1.as_ref()),
        ("h2", awg.h2.as_ref()),
        ("h3", awg.h3.as_ref()),
        ("h4", awg.h4.as_ref()),
    ] {
        if let Some(val) = value {
            obj.insert(key.to_owned(), common::range_or_int_to_value(val));
        }
    }
    common::insert_opt_str(&mut obj, "i1", awg.i1.as_deref());
    common::insert_opt_str(&mut obj, "i2", awg.i2.as_deref());
    common::insert_opt_str(&mut obj, "i3", awg.i3.as_deref());
    common::insert_opt_str(&mut obj, "i4", awg.i4.as_deref());
    common::insert_opt_str(&mut obj, "i5", awg.i5.as_deref());
    common::insert_opt_str(
        &mut obj,
        "header-protection-key",
        awg.header_protection_key.as_deref(),
    );
    for (key, value) in [
        (
            "content-padding-addition",
            awg.content_padding_addition.as_ref(),
        ),
        ("rekey-after-time", awg.rekey_after_time.as_ref()),
        ("rekey-timeout", awg.rekey_timeout.as_ref()),
        ("reject-after-time", awg.reject_after_time.as_ref()),
        ("keepalive-timeout", awg.keepalive_timeout.as_ref()),
        (
            "max-handshake-attempts",
            awg.max_handshake_attempts.as_ref(),
        ),
    ] {
        if let Some(val) = value {
            obj.insert(key.to_owned(), common::range_or_int_to_value(val));
        }
    }
    common::insert_opt_bool(&mut obj, "random-trailers", awg.random_trailers);
    common::insert_opt_bool(&mut obj, "disable-cookies", awg.disable_cookies);
    obj
}

fn emit_wg_peer(out: &mut Map<String, Value>, peer: &WireGuardPeer) {
    common::insert_opt_str(out, "server", peer.server.as_deref());
    common::insert_opt_u16(out, "port", peer.port);
    out.insert(
        "public-key".to_owned(),
        Value::String(peer.public_key.clone()),
    );
    common::insert_opt_str(out, "pre-shared-key", peer.preshared_key.as_deref());
    common::insert_string_list(out, "allowed-ips", &peer.allowed_ips);
    common::insert_opt_u16(
        out,
        "persistent-keepalive",
        peer.persistent_keepalive_interval,
    );
    emit_reserved(out, peer.reserved.as_deref());
}

pub(super) fn emit_wireguard(
    node: &IrNode,
    proxy: &WireGuardProxy,
    warnings: &mut Vec<String>,
) -> Value {
    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(node.tag.clone()));
    out.insert("type".to_owned(), Value::String("wireguard".to_owned()));
    out.insert(
        "private-key".to_owned(),
        Value::String(proxy.private_key.clone()),
    );

    let mut ipv4 = None;
    let mut ipv6 = None;
    let mut dropped_addrs = 0_usize;
    for addr in &proxy.address_cidr {
        if addr.contains(':') {
            if ipv6.is_none() {
                ipv6 = Some(addr.as_str());
            } else {
                dropped_addrs += 1;
            }
        } else if ipv4.is_none() {
            ipv4 = Some(addr.as_str());
        } else {
            dropped_addrs += 1;
        }
    }
    common::insert_opt_str(&mut out, "ip", ipv4);
    common::insert_opt_str(&mut out, "ipv6", ipv6);
    if dropped_addrs > 0 {
        warnings.push(format!(
            "proxy \"{}\": dropped {dropped_addrs} extra WireGuard address(es) (Clash supports one ip and one ipv6)",
            node.tag
        ));
    }
    common::insert_opt_u32(&mut out, "mtu", proxy.mtu);

    if proxy.peers.len() == 1 {
        emit_wg_peer(&mut out, &proxy.peers[0]);
    } else if !proxy.peers.is_empty() {
        let peers: Vec<Value> = proxy
            .peers
            .iter()
            .map(|peer| {
                let mut peer_obj = Map::new();
                emit_wg_peer(&mut peer_obj, peer);
                Value::Object(peer_obj)
            })
            .collect();
        out.insert("peers".to_owned(), Value::Array(peers));
    }

    if let Some(awg) = &proxy.awg {
        let awg_obj = emit_awg(awg);
        if !awg_obj.is_empty() {
            out.insert("amnezia-wg-option".to_owned(), Value::Object(awg_obj));
        }
    }
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_mieru(node: &IrNode, proxy: &MieruProxy, warnings: &mut Vec<String>) -> Value {
    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(node.tag.clone()));
    out.insert("type".to_owned(), Value::String("mieru".to_owned()));
    out.insert("server".to_owned(), Value::String(proxy.server.clone()));
    common::insert_opt_u16(&mut out, "port", proxy.port);
    if let Some(range) = proxy.port_range {
        out.insert("port-range".to_owned(), Value::String(range.format_dash()));
    }
    out.insert(
        "transport".to_owned(),
        Value::String(proxy.transport.clone()),
    );
    out.insert("username".to_owned(), Value::String(proxy.username.clone()));
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));
    common::insert_opt_str(&mut out, "multiplexing", proxy.multiplexing.as_deref());
    common::insert_opt_str(&mut out, "handshake-mode", proxy.handshake_mode.as_deref());
    common::insert_opt_str(
        &mut out,
        "traffic-pattern",
        proxy.traffic_pattern.as_deref(),
    );
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_sudoku(node: &IrNode, proxy: &SudokuProxy, warnings: &mut Vec<String>) -> Value {
    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(node.tag.clone()));
    out.insert("type".to_owned(), Value::String("sudoku".to_owned()));
    out.insert("server".to_owned(), Value::String(proxy.server.clone()));
    out.insert("port".to_owned(), Value::Number(Number::from(proxy.port)));
    out.insert("key".to_owned(), Value::String(proxy.key.clone()));
    common::insert_opt_str(&mut out, "aead-method", proxy.aead_method.as_deref());
    common::insert_opt_u8(&mut out, "padding-min", proxy.padding_min);
    common::insert_opt_u8(&mut out, "padding-max", proxy.padding_max);
    common::insert_opt_str(&mut out, "table-type", proxy.table_type.as_deref());
    common::insert_opt_bool(&mut out, "enable-pure-downlink", proxy.enable_pure_downlink);
    common::insert_opt_str(&mut out, "custom-table", proxy.custom_table.as_deref());
    common::insert_string_list(&mut out, "custom-tables", &proxy.custom_tables);
    common::insert_opt_str(&mut out, "multiplex", proxy.multiplex.as_deref());

    if let Some(mask) = &proxy.http_mask {
        let mut hm = Map::new();
        if mask.enabled {
            common::insert_opt_str(&mut hm, "mode", mask.mode.as_deref());
            common::insert_opt_str(&mut hm, "host", mask.host.as_deref());
            common::insert_opt_str(&mut hm, "path-root", mask.path_root.as_deref());
            if let Some(mask_tls) = &mask.tls {
                hm.insert("tls".to_owned(), Value::Bool(true));
                common::emit_tls_fields(&mut out, mask_tls, false, false, &node.tag, warnings);
            }
        } else {
            hm.insert("disable".to_owned(), Value::Bool(true));
        }
        out.insert("httpmask".to_owned(), Value::Object(hm));
    } else if let Some(base_tls) = &proxy.tls {
        common::emit_tls_fields(&mut out, base_tls, false, false, &node.tag, warnings);
    }
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_shadowquic(
    node: &IrNode,
    proxy: &ShadowQuicProxy,
    warnings: &mut Vec<String>,
) -> Value {
    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(node.tag.clone()));
    out.insert("type".to_owned(), Value::String("shadowquic".to_owned()));
    out.insert("server".to_owned(), Value::String(proxy.server.clone()));
    out.insert("port".to_owned(), Value::Number(Number::from(proxy.port)));
    out.insert("username".to_owned(), Value::String(proxy.username.clone()));
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));
    common::insert_opt_str(&mut out, "sni", proxy.server_name.as_deref());
    common::insert_string_list(&mut out, "alpn", &proxy.alpn);
    common::insert_opt_str(
        &mut out,
        "congestion-controller",
        proxy.congestion_control.as_deref(),
    );
    common::insert_opt_bool(&mut out, "udp-over-stream", proxy.udp_over_stream);
    common::insert_opt_bool(&mut out, "zero-rtt", proxy.zero_rtt_handshake);
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_trusttunnel(
    node: &IrNode,
    proxy: &TrustTunnelProxy,
    warnings: &mut Vec<String>,
) -> Value {
    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(node.tag.clone()));
    out.insert("type".to_owned(), Value::String("trusttunnel".to_owned()));
    out.insert("server".to_owned(), Value::String(proxy.server.clone()));
    out.insert("port".to_owned(), Value::Number(Number::from(proxy.port)));
    out.insert("username".to_owned(), Value::String(proxy.username.clone()));
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));
    common::insert_opt_bool(&mut out, "health-check", proxy.health_check);
    common::insert_opt_bool(&mut out, "quic", proxy.quic);
    common::insert_opt_str(
        &mut out,
        "congestion-controller",
        proxy.quic_congestion_control.as_deref(),
    );
    common::emit_tls_fields(&mut out, &proxy.tls, false, false, &node.tag, warnings);
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_masque(node: &IrNode, proxy: &MasqueProxy, warnings: &mut Vec<String>) -> Value {
    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(node.tag.clone()));
    out.insert("type".to_owned(), Value::String("masque".to_owned()));
    out.insert("server".to_owned(), Value::String(proxy.server.clone()));
    out.insert("port".to_owned(), Value::Number(Number::from(proxy.port)));
    out.insert(
        "private-key".to_owned(),
        Value::String(proxy.private_key.clone()),
    );
    common::insert_opt_str(&mut out, "public-key", proxy.public_key.as_deref());
    common::insert_opt_str(&mut out, "ip", proxy.ipv4.as_deref());
    common::insert_opt_str(&mut out, "ipv6", proxy.ipv6.as_deref());
    common::insert_opt_str(&mut out, "uri", proxy.uri.as_deref());
    common::insert_opt_str(&mut out, "sni", proxy.server_name.as_deref());
    common::insert_opt_u32(&mut out, "mtu", proxy.mtu);
    if proxy.insecure {
        out.insert("skip-cert-verify".to_owned(), Value::Bool(true));
    }
    common::insert_opt_str(&mut out, "network", proxy.network.as_deref());
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_naive(
    node: &IrNode,
    proxy: &NaiveProxy,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    if let Some((_, reason)) =
        formats::check_naive_tls_constraints(&proxy.tls, proxy.network == NaiveNetwork::Http)
    {
        warnings.push(format!("proxy \"{}\": skipped ({reason})", node.tag));
        return None;
    }
    if proxy.network == NaiveNetwork::Http
        && (proxy.tls.enabled
            || proxy.tls.server_name.is_some()
            || proxy.tls.ech.is_some()
            || !proxy.tls.ca_certificate_pem.is_empty())
    {
        warnings.push(format!(
            "proxy \"{}\": skipped (plaintext http naive proxy cannot carry TLS options)",
            node.tag
        ));
        return None;
    }

    let extra_headers_crlf = match formats::format_naive_headers_crlf(&proxy.extra_headers) {
        Ok(text) => text,
        Err(reason) => {
            warnings.push(format!(
                "proxy \"{}\": skipped (invalid extra-headers: {reason})",
                node.tag
            ));
            return None;
        }
    };

    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(node.tag.clone()));
    out.insert("type".to_owned(), Value::String("naive".to_owned()));
    out.insert("server".to_owned(), Value::String(proxy.server.clone()));
    out.insert("port".to_owned(), Value::Number(Number::from(proxy.port)));
    match proxy.network {
        NaiveNetwork::Https => {}
        NaiveNetwork::Quic => {
            out.insert("protocol".to_owned(), Value::String("quic".to_owned()));
        }
        NaiveNetwork::Http => {
            out.insert("protocol".to_owned(), Value::String("http".to_owned()));
        }
    }
    common::insert_opt_str(&mut out, "username", proxy.username.as_deref());
    common::insert_opt_str(&mut out, "password", proxy.password.as_deref());
    if proxy.network != NaiveNetwork::Http {
        common::insert_opt_str(&mut out, "sni", proxy.tls.server_name.as_deref());
        if let Some(ech) = &proxy.tls.ech {
            let mut obj = Map::new();
            obj.insert("enable".to_owned(), Value::Bool(true));
            common::insert_opt_str(&mut obj, "config", ech.config_base64.as_deref());
            common::insert_opt_str(
                &mut obj,
                "query-server-name",
                ech.query_server_name.as_deref(),
            );
            out.insert("ech-opts".to_owned(), Value::Object(obj));
        }
        if let Some(ca) = ir::join_pem_lines(&proxy.tls.ca_certificate_pem) {
            out.insert("ca".to_owned(), Value::String(ca));
        }
    }
    common::insert_opt_u32(&mut out, "insecure-concurrency", proxy.insecure_concurrency);
    if !extra_headers_crlf.is_empty() {
        out.insert(
            "extra-headers".to_owned(),
            Value::String(extra_headers_crlf),
        );
    }
    common::insert_opt_u32(&mut out, "idle-timeout", proxy.idle_timeout_secs);
    common::insert_opt_u32(&mut out, "tunnel-timeout", proxy.tunnel_timeout_secs);
    common::insert_opt_str(
        &mut out,
        "congestion-controller",
        proxy.quic_congestion_control.as_deref(),
    );
    common::emit_udp_over_tcp(&mut out, proxy.udp_over_tcp);
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Some(Value::Object(out))
}
