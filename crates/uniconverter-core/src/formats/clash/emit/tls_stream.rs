//! Clash emitters for `hysteria`, `hysteria2`, `trojan`, and `tuic`.

use serde_json::{Map, Number, Value};

use super::super::common;
use super::v2ray;
use crate::ir::{Hysteria2Proxy, HysteriaProxy, IrNode, PortRange, TrojanProxy, TuicProxy};

fn endpoint_map(tag: &str, proxy_type: &str, server: &str, port: u16) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(tag.to_owned()));
    out.insert("type".to_owned(), Value::String(proxy_type.to_owned()));
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    out.insert("port".to_owned(), Value::Number(Number::from(port)));
    out
}

pub(super) fn emit_hysteria(
    node: &IrNode,
    proxy: &HysteriaProxy,
    warnings: &mut Vec<String>,
) -> Value {
    let mut out = endpoint_map(&node.tag, "hysteria", &proxy.server, proxy.port);
    common::insert_opt_str(&mut out, "protocol", proxy.protocol.as_deref());
    out.insert("up".to_owned(), Value::String(proxy.up.clone()));
    out.insert("down".to_owned(), Value::String(proxy.down.clone()));
    common::insert_opt_str(&mut out, "obfs", proxy.obfs.as_deref());
    common::insert_opt_str(&mut out, "auth-str", proxy.auth_str.as_deref());
    common::emit_tls_fields(&mut out, &proxy.tls, false, false, &node.tag, warnings);
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_hysteria2(
    node: &IrNode,
    proxy: &Hysteria2Proxy,
    warnings: &mut Vec<String>,
) -> Value {
    let mut out = endpoint_map(&node.tag, "hysteria2", &proxy.server, proxy.port);
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));
    if !proxy.server_ports.is_empty() {
        let formatted: Vec<String> = proxy
            .server_ports
            .iter()
            .copied()
            .map(PortRange::format_dash)
            .collect();
        out.insert("ports".to_owned(), Value::String(formatted.join(",")));
    }
    common::insert_opt_str(&mut out, "hop-interval", proxy.hop_interval.as_deref());
    if let Some(up) = proxy.up_mbps {
        out.insert("up".to_owned(), Value::String(format!("{up} Mbps")));
    }
    if let Some(down) = proxy.down_mbps {
        out.insert("down".to_owned(), Value::String(format!("{down} Mbps")));
    }
    if let Some(obfs_pass) = &proxy.obfs_salamander_password {
        out.insert("obfs".to_owned(), Value::String("salamander".to_owned()));
        out.insert("obfs-password".to_owned(), Value::String(obfs_pass.clone()));
    }
    common::emit_tls_fields(&mut out, &proxy.tls, false, false, &node.tag, warnings);
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_trojan(node: &IrNode, proxy: &TrojanProxy, warnings: &mut Vec<String>) -> Value {
    let mut out = endpoint_map(&node.tag, "trojan", &proxy.server, proxy.port);
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));
    if let Some(transport) = &proxy.transport {
        v2ray::emit_base_transport(&mut out, transport, &node.tag, warnings);
    }
    if let Some(mux) = &proxy.multiplex {
        common::emit_multiplex(&mut out, mux, &node.tag, warnings);
    }
    if let Some(tls_opts) = &proxy.tls {
        common::emit_tls_fields(&mut out, tls_opts, false, false, &node.tag, warnings);
    }
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_tuic(node: &IrNode, proxy: &TuicProxy, warnings: &mut Vec<String>) -> Value {
    let mut out = endpoint_map(&node.tag, "tuic", &proxy.server, proxy.port);
    out.insert("uuid".to_owned(), Value::String(proxy.uuid.clone()));
    common::insert_opt_str(&mut out, "password", proxy.password.as_deref());
    common::insert_opt_u64(&mut out, "heartbeat-interval", proxy.heartbeat_ms);
    common::insert_opt_bool(&mut out, "reduce-rtt", proxy.zero_rtt_handshake);
    common::insert_opt_str(&mut out, "udp-relay-mode", proxy.udp_relay_mode.as_deref());
    common::insert_opt_str(
        &mut out,
        "congestion-controller",
        proxy.congestion_control.as_deref(),
    );
    common::insert_opt_bool(&mut out, "udp-over-stream", proxy.udp_over_stream);
    common::emit_tls_fields(&mut out, &proxy.tls, false, false, &node.tag, warnings);
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}
