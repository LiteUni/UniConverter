//! Upstream sing-box outbound and endpoint bidirectional converters.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::formats;
use crate::formats::EmitOptions;
use crate::formats::singbox_common::{
    self as sb_common, DialectHooks, dial, tls as sb_tls, transport as sb_transport,
};
use crate::ir::{
    AnyTlsProxy, HttpProxy, Hysteria2Proxy, HysteriaProxy, IrNode, IrProtocol, NaiveNetwork,
    NaiveProxy, OpenVpnControlWrap, OpenVpnControlWrapType, OpenVpnProxy, ShadowTlsProxy,
    ShadowsocksProxy, Sip003Plugin, SnellProxy, Socks5Proxy, SshProxy, TailscaleProxy, TrojanProxy,
    TuicProxy, UdpOverTcp, VlessProxy, VmessProxy, WireGuardPeer, WireGuardProxy,
};
use crate::wire::helpers::{self, FieldError};

const MAX_SERVER_PORTS: usize = 1024;
const TUIC_UDP_RELAY_MODES: &[&str] = &["native", "quic"];
const TUIC_CONGESTION_CONTROLS: &[&str] = &["cubic", "new_reno", "bbr"];
const NAIVE_QUIC_CONGESTION_CONTROLS: &[&str] = &["bbr", "bbr2", "cubic", "reno"];
const OPENVPN_PROTOS: &[&str] = &["udp", "tcp"];
const SNELL_OBFS_MODES: &[&str] = &["http", "tls"];
const DEFAULT_WG_ALLOWED_IPS: &[&str] = &["0.0.0.0/0", "::/0"];

/// Parses an upstream sing-box outbound, falling back to `hooks` for dialect extensions.
///
/// # Errors
///
/// Returns [`FieldError`] when the outbound type or any of its fields is invalid or unsupported.
pub(crate) fn parse_outbound<H: DialectHooks>(
    outbound_type: &str,
    obj: &Map<String, Value>,
    hooks: &H,
) -> Result<IrNode, FieldError> {
    let tag = helpers::required_str(obj, "tag", "tag")?;
    match outbound_type {
        "direct" => Ok(node_with_dial(tag, IrProtocol::Direct, obj, false)?),
        "block" => Ok(IrNode::new(tag, IrProtocol::Block)),
        "http" => parse_http(tag, obj),
        "socks" => parse_socks(tag, obj),
        "shadowsocks" => parse_shadowsocks(tag, obj),
        "shadowtls" => parse_shadowtls(tag, obj),
        "vmess" => parse_vmess(tag, obj, hooks),
        "vless" => parse_vless(tag, obj, hooks),
        "trojan" => parse_trojan(tag, obj),
        "hysteria" => parse_hysteria(tag, obj),
        "hysteria2" => parse_hysteria2(tag, obj),
        "tuic" => parse_tuic(tag, obj),
        "anytls" => parse_anytls(tag, obj),
        "ssh" => parse_ssh(tag, obj),
        "snell" => parse_snell(tag, obj),
        "naive" => parse_naive(tag, obj),
        other => hooks.parse_ext_outbound(other, obj),
    }
}

/// Parses an upstream sing-box endpoint, falling back to `hooks` for dialect extensions.
///
/// # Errors
///
/// Returns [`FieldError`] when the endpoint type or any of its fields is invalid or unsupported.
pub(crate) fn parse_endpoint<H: DialectHooks>(
    endpoint_type: &str,
    obj: &Map<String, Value>,
    hooks: &H,
) -> Result<IrNode, FieldError> {
    let tag = helpers::required_str(obj, "tag", "tag")?;
    match endpoint_type {
        "wireguard" => parse_wireguard(tag, obj, hooks),
        "tailscale" => parse_tailscale(tag, obj),
        "openvpn-client" => parse_openvpn(tag, obj),
        other => hooks.parse_ext_endpoint(other, obj),
    }
}

/// Emits a canonical IR node as a sing-box or Hiddify JSON object map.
///
/// # Errors
///
/// Returns [`FieldError`] when the dialect cannot represent the node without losing semantics.
pub(crate) fn emit_node<H: DialectHooks>(
    node: &IrNode,
    options: &EmitOptions,
    hooks: &H,
) -> Result<Map<String, Value>, FieldError> {
    match &node.protocol {
        IrProtocol::Direct => {
            let mut out = base_header("direct", &node.tag);
            dial::emit_dial_fields(&mut out, &node.dial, options, true, false);
            Ok(out)
        }
        IrProtocol::Block => Ok(base_header("block", &node.tag)),
        IrProtocol::Http(p) => Ok(emit_http(node, p, options)),
        IrProtocol::Socks5(p) => emit_socks(node, p, options),
        IrProtocol::Shadowsocks(p) => emit_shadowsocks(node, p, options),
        IrProtocol::ShadowTls(p) => Ok(emit_shadowtls(node, p, options)),
        IrProtocol::Vmess(p) => emit_vmess(node, p, options, hooks),
        IrProtocol::Vless(p) => emit_vless(node, p, options, hooks),
        IrProtocol::Trojan(p) => emit_trojan(node, p, options),
        IrProtocol::Hysteria(p) => emit_hysteria(node, p, options),
        IrProtocol::Hysteria2(p) => Ok(emit_hysteria2(node, p, options)),
        IrProtocol::Tuic(p) => Ok(emit_tuic(node, p, options)),
        IrProtocol::AnyTls(p) => Ok(emit_anytls(node, p, options)),
        IrProtocol::Ssh(p) => Ok(emit_ssh(node, p, options)),
        IrProtocol::Snell(p) => emit_snell(node, p, options),
        IrProtocol::WireGuard(p) => {
            if p.awg.is_some() {
                hooks.emit_awg_endpoint(node, options)
            } else {
                Ok(emit_wireguard_base(
                    node,
                    p,
                    options,
                    "wireguard",
                    "pre_shared_key",
                ))
            }
        }
        IrProtocol::Tailscale(p) => Ok(emit_tailscale(node, p, options)),
        IrProtocol::OpenVpn(p) => emit_openvpn(node, p, options),
        IrProtocol::Naive(p) => emit_naive(node, p, options),
        IrProtocol::Mieru(_)
        | IrProtocol::Sudoku(_)
        | IrProtocol::ShadowQuic(_)
        | IrProtocol::TrustTunnel(_)
        | IrProtocol::Masque(_) => hooks.emit_ext_outbound(node, options),
    }
}

pub(crate) fn base_header(kind: &str, tag: &str) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String(kind.to_owned()));
    out.insert("tag".to_owned(), Value::String(tag.to_owned()));
    out
}

pub(crate) fn server_header(kind: &str, tag: &str, server: &str, port: u16) -> Map<String, Value> {
    let mut out = base_header(kind, tag);
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    out.insert("server_port".to_owned(), Value::Number(port.into()));
    out
}

fn node_with_dial(
    tag: &str,
    protocol: IrProtocol,
    obj: &Map<String, Value>,
    read_network: bool,
) -> Result<IrNode, FieldError> {
    Ok(IrNode {
        tag: tag.to_owned(),
        protocol,
        dial: dial::parse_dial_fields(obj, read_network)?,
        auxiliary: false,
    })
}

fn parse_http(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let username = helpers::optional_str(obj, "username", "username")?.map(str::to_owned);
    let password = helpers::optional_str(obj, "password", "password")?.map(str::to_owned);
    let tls = sb_tls::parse_tls_opt(obj, "tls", "tls")?;
    node_with_dial(
        tag,
        IrProtocol::Http(HttpProxy {
            server,
            port,
            username,
            password,
            tls,
        }),
        obj,
        false,
    )
}

fn emit_http(node: &IrNode, proxy: &HttpProxy, options: &EmitOptions) -> Map<String, Value> {
    let mut out = server_header("http", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, false);
    if let Some(username) = proxy.username.as_deref() {
        out.insert("username".to_owned(), Value::String(username.to_owned()));
        sb_common::insert_str(&mut out, "password", proxy.password.as_deref());
    }
    if let Some(tls) = &proxy.tls
        && tls.enabled
    {
        out.insert("tls".to_owned(), sb_tls::emit_tls(tls));
    }
    out
}

fn parse_socks(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let username = helpers::optional_str(obj, "username", "username")?.map(str::to_owned);
    let password = helpers::optional_str(obj, "password", "password")?.map(str::to_owned);
    if obj.get("tls").is_some_and(|v| !v.is_null()) {
        return Err(FieldError::new(
            "sing-box does not support a TLS layer on SOCKS",
        ));
    }
    node_with_dial(
        tag,
        IrProtocol::Socks5(Socks5Proxy {
            server,
            port,
            username,
            password,
            tls: None,
        }),
        obj,
        true,
    )
}

fn emit_socks(
    node: &IrNode,
    proxy: &Socks5Proxy,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    if proxy.tls.as_ref().is_some_and(|tls| tls.enabled) {
        return Err(FieldError::new(
            "sing-box does not support a TLS layer on SOCKS",
        ));
    }
    let mut out = server_header("socks", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, true);
    if let Some(username) = proxy.username.as_deref() {
        out.insert("username".to_owned(), Value::String(username.to_owned()));
        sb_common::insert_str(&mut out, "password", proxy.password.as_deref());
    }
    Ok(out)
}

fn parse_shadowsocks(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::optional_str(obj, "server", "server")?.map(str::to_owned);
    let port = helpers::optional_u16_port(obj, "server_port", "server_port")?;
    if server.is_some() != port.is_some() {
        return Err(FieldError::new(
            "shadowsocks requires both server and server_port or neither",
        ));
    }
    let cipher = helpers::required_str(obj, "method", "method")?.to_owned();
    let password = helpers::required_str(obj, "password", "password")?.to_owned();
    let plugin = if let Some(name) = helpers::optional_str(obj, "plugin", "plugin")? {
        let raw_opts = helpers::optional_str(obj, "plugin_opts", "plugin_opts")?;
        Some(parse_sip003_plugin(name, raw_opts))
    } else {
        None
    };
    let udp_over_tcp = parse_udp_over_tcp(obj)?;
    let multiplex = sb_transport::parse_multiplex(obj)?;

    node_with_dial(
        tag,
        IrProtocol::Shadowsocks(ShadowsocksProxy {
            server,
            port,
            cipher,
            password,
            plugin,
            udp_over_tcp,
            multiplex,
        }),
        obj,
        true,
    )
}

fn emit_shadowsocks(
    node: &IrNode,
    proxy: &ShadowsocksProxy,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    if proxy.server.is_some() != proxy.port.is_some() {
        return Err(FieldError::new(
            "shadowsocks requires both server and server_port or neither",
        ));
    }
    let mut out = base_header("shadowsocks", &node.tag);
    if let (Some(server), Some(port)) = (proxy.server.as_deref(), proxy.port) {
        out.insert("server".to_owned(), Value::String(server.to_owned()));
        out.insert("server_port".to_owned(), Value::Number(port.into()));
    }
    dial::emit_dial_fields(&mut out, &node.dial, options, true, true);
    out.insert("method".to_owned(), Value::String(proxy.cipher.clone()));
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));
    if let Some(plugin) = &proxy.plugin {
        let mapped_name = if plugin.name == "obfs" {
            "obfs-local"
        } else {
            &plugin.name
        };
        out.insert("plugin".to_owned(), Value::String(mapped_name.to_owned()));
        out.insert(
            "plugin_opts".to_owned(),
            Value::String(format_sip003_opts(plugin)),
        );
    }
    helpers::insert_if_some(
        &mut out,
        "multiplex",
        proxy
            .multiplex
            .as_ref()
            .and_then(sb_transport::emit_multiplex),
    );
    helpers::insert_if_some(
        &mut out,
        "udp_over_tcp",
        emit_udp_over_tcp(proxy.udp_over_tcp),
    );
    Ok(out)
}

fn emit_udp_over_tcp(uot: Option<UdpOverTcp>) -> Option<Value> {
    let uot = uot?;
    let mut uot_out = Map::new();
    uot_out.insert("enabled".to_owned(), Value::Bool(true));
    if let Some(version) = uot.version {
        uot_out.insert("version".to_owned(), Value::Number(version.into()));
    }
    Some(Value::Object(uot_out))
}

fn validate_naive_tls(tls: &crate::ir::TlsOptions) -> Result<(), FieldError> {
    if let Some((path, reason)) = formats::check_naive_tls_constraints(tls, false) {
        return Err(FieldError::field(path, reason));
    }
    Ok(())
}

fn parse_naive(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let username = helpers::optional_str(obj, "username", "username")?.map(str::to_owned);
    let password = helpers::optional_str(obj, "password", "password")?.map(str::to_owned);
    let quic = helpers::optional_bool(obj, "quic", "quic")?.unwrap_or(false);
    let network = if quic {
        NaiveNetwork::Quic
    } else {
        NaiveNetwork::Https
    };
    let insecure_concurrency =
        helpers::optional_u32(obj, "insecure_concurrency", "insecure_concurrency")?;
    let extra_headers = match helpers::optional_object(obj, "extra_headers", "extra_headers")? {
        Some(map) => formats::parse_naive_header_map(map, "extra_headers")?,
        None => Vec::new(),
    };
    let stream_receive_window =
        sb_common::optional_range_or_int(obj, "stream_receive_window", "stream_receive_window")?;
    let quic_session_receive_window = sb_common::optional_range_or_int(
        obj,
        "quic_session_receive_window",
        "quic_session_receive_window",
    )?;
    let udp_over_tcp = parse_udp_over_tcp(obj)?;
    let quic_congestion_control = sb_common::optional_enum_str(
        obj,
        "quic_congestion_control",
        "quic_congestion_control",
        NAIVE_QUIC_CONGESTION_CONTROLS,
    )?
    .map(str::to_owned);
    let tls = sb_tls::parse_tls_opt(obj, "tls", "tls")?
        .ok_or_else(|| FieldError::field("tls", "naive requires tls configuration"))?;
    validate_naive_tls(&tls)?;

    node_with_dial(
        tag,
        IrProtocol::Naive(NaiveProxy {
            server,
            port,
            username,
            password,
            network,
            insecure_concurrency,
            extra_headers,
            udp_over_tcp,
            quic_congestion_control,
            stream_receive_window,
            quic_session_receive_window,
            idle_timeout_secs: None,
            tunnel_timeout_secs: None,
            tls,
        }),
        obj,
        false,
    )
}

fn emit_naive(
    node: &IrNode,
    proxy: &NaiveProxy,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    if proxy.network == NaiveNetwork::Http {
        return Err(FieldError::new(
            "sing-box does not support plaintext HTTP NaiveProxy",
        ));
    }
    validate_naive_tls(&proxy.tls)?;
    if let Some(cc) = proxy.quic_congestion_control.as_deref()
        && !NAIVE_QUIC_CONGESTION_CONTROLS.contains(&cc)
    {
        return Err(FieldError::field(
            "quic_congestion_control",
            format!("unsupported value \"{cc}\""),
        ));
    }

    let mut header_map = Map::new();
    for (key, value) in &proxy.extra_headers {
        formats::validate_naive_header(key, value)
            .map_err(|msg| FieldError::field("extra_headers", msg))?;
        match header_map.get_mut(key) {
            Some(slot @ Value::String(_)) => {
                let first = std::mem::replace(slot, Value::Null);
                *slot = Value::Array(vec![first, Value::String(value.clone())]);
            }
            Some(Value::Array(items)) => items.push(Value::String(value.clone())),
            _ => {
                header_map.insert(key.clone(), Value::String(value.clone()));
            }
        }
    }

    let mut out = server_header("naive", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, false);
    sb_common::insert_str(&mut out, "username", proxy.username.as_deref());
    sb_common::insert_str(&mut out, "password", proxy.password.as_deref());
    helpers::insert_if_some(
        &mut out,
        "insecure_concurrency",
        proxy.insecure_concurrency.map(|v| Value::Number(v.into())),
    );
    if !header_map.is_empty() {
        out.insert("extra_headers".to_owned(), Value::Object(header_map));
    }
    helpers::insert_if_some(
        &mut out,
        "stream_receive_window",
        proxy
            .stream_receive_window
            .as_ref()
            .map(sb_common::range_or_int_to_value),
    );
    helpers::insert_if_some(
        &mut out,
        "udp_over_tcp",
        emit_udp_over_tcp(proxy.udp_over_tcp),
    );
    if proxy.network == NaiveNetwork::Quic {
        out.insert("quic".to_owned(), Value::Bool(true));
    }
    sb_common::insert_str(
        &mut out,
        "quic_congestion_control",
        proxy.quic_congestion_control.as_deref(),
    );
    helpers::insert_if_some(
        &mut out,
        "quic_session_receive_window",
        proxy
            .quic_session_receive_window
            .as_ref()
            .map(sb_common::range_or_int_to_value),
    );
    out.insert("tls".to_owned(), sb_tls::emit_tls(&proxy.tls));
    Ok(out)
}

fn parse_udp_over_tcp(obj: &Map<String, Value>) -> Result<Option<UdpOverTcp>, FieldError> {
    let Some(value) = obj.get("udp_over_tcp").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match value {
        Value::Bool(enabled) => Ok(enabled.then_some(UdpOverTcp { version: None })),
        Value::Object(uot_obj) => {
            if helpers::optional_bool(uot_obj, "enabled", "udp_over_tcp.enabled")? != Some(true) {
                return Ok(None);
            }
            let version = match uot_obj.get("version").filter(|v| !v.is_null()) {
                Some(raw) => match helpers::parse_u64_exact(raw) {
                    Some(1) => Some(1),
                    Some(2) => Some(2),
                    _ => {
                        return Err(FieldError::field("udp_over_tcp.version", "expected 1 or 2"));
                    }
                },
                None => None,
            };
            Ok(Some(UdpOverTcp { version }))
        }
        _ => Err(FieldError::field(
            "udp_over_tcp",
            "expected boolean or object",
        )),
    }
}

fn split_sip003_parts(raw: &str) -> Vec<(String, Option<String>)> {
    let mut parts = Vec::new();
    let mut key = String::new();
    let mut value = String::new();
    let mut in_value = false;
    let mut escaped = false;

    for ch in raw.chars() {
        if escaped {
            if in_value {
                value.push(ch);
            } else {
                key.push(ch);
            }
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            ';' => {
                if !key.is_empty() {
                    parts.push((
                        std::mem::take(&mut key),
                        in_value.then(|| std::mem::take(&mut value)),
                    ));
                }
                value.clear();
                in_value = false;
            }
            '=' if !in_value => in_value = true,
            _ if in_value => value.push(ch),
            _ => key.push(ch),
        }
    }
    if !key.is_empty() {
        parts.push((key, in_value.then_some(value)));
    }
    parts
}

fn parse_sip003_plugin(name: &str, raw_opts: Option<&str>) -> Sip003Plugin {
    let mut plugin = Sip003Plugin {
        name: name.to_owned(),
        mode: None,
        host: None,
        path: None,
        tls: None,
        mux: None,
        extra: BTreeMap::new(),
    };
    let Some(opts) = raw_opts.filter(|s| !s.is_empty()) else {
        return plugin;
    };

    for (key, value) in split_sip003_parts(opts) {
        match (key.as_str(), value) {
            ("mode", Some(v)) => plugin.mode = Some(v),
            ("host", Some(v)) => plugin.host = Some(v),
            ("path", Some(v)) => plugin.path = Some(v),
            ("tls", None) => plugin.tls = Some(true),
            ("tls", Some(v)) if v.eq_ignore_ascii_case("true") => plugin.tls = Some(true),
            ("tls", Some(v)) if v.eq_ignore_ascii_case("false") => plugin.tls = Some(false),
            ("mux", Some(v)) if v.eq_ignore_ascii_case("true") => plugin.mux = Some(true),
            ("mux", Some(v)) if v.eq_ignore_ascii_case("false") => plugin.mux = Some(false),
            (_, Some(v)) => {
                plugin.extra.insert(key, v);
            }
            (_, None) => {
                plugin.extra.insert(key, String::new());
            }
        }
    }
    plugin
}

fn escape_sip003(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | ';' | '=') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

fn format_sip003_opts(plugin: &Sip003Plugin) -> String {
    let mut parts = Vec::new();
    if let Some(mode) = plugin.mode.as_deref() {
        parts.push(format!("mode={}", escape_sip003(mode)));
    }
    if let Some(host) = plugin.host.as_deref() {
        parts.push(format!("host={}", escape_sip003(host)));
    }
    if plugin.tls == Some(true) {
        parts.push("tls".to_owned());
    }
    if let Some(path) = plugin.path.as_deref() {
        parts.push(format!("path={}", escape_sip003(path)));
    }
    if let Some(mux) = plugin.mux {
        parts.push(format!("mux={mux}"));
    }
    for (key, value) in &plugin.extra {
        if value.is_empty() {
            parts.push(escape_sip003(key));
        } else {
            parts.push(format!("{}={}", escape_sip003(key), escape_sip003(value)));
        }
    }
    parts.join(";")
}

fn parse_shadowtls(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let raw_version = obj
        .get("version")
        .filter(|v| !v.is_null())
        .map_or(Some(1), helpers::parse_u64_exact);
    let version = match raw_version {
        Some(1) => 1_u8,
        Some(2) => 2_u8,
        Some(3) => 3_u8,
        _ => {
            return Err(FieldError::field(
                "version",
                "expected ShadowTLS version 1, 2, or 3",
            ));
        }
    };
    let password = helpers::optional_str(obj, "password", "password")?.map(str::to_owned);
    let tls = sb_tls::parse_tls_opt(obj, "tls", "tls")?.unwrap_or_default();
    node_with_dial(
        tag,
        IrProtocol::ShadowTls(ShadowTlsProxy {
            server,
            port,
            version,
            password,
            tls,
        }),
        obj,
        false,
    )
}

fn emit_shadowtls(
    node: &IrNode,
    proxy: &ShadowTlsProxy,
    options: &EmitOptions,
) -> Map<String, Value> {
    let mut out = server_header("shadowtls", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, false);
    out.insert("version".to_owned(), Value::Number(proxy.version.into()));
    sb_common::insert_str(&mut out, "password", proxy.password.as_deref());
    out.insert("tls".to_owned(), sb_tls::emit_tls(&proxy.tls));
    out
}

fn parse_vmess<H: DialectHooks>(
    tag: &str,
    obj: &Map<String, Value>,
    hooks: &H,
) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let uuid = helpers::required_str(obj, "uuid", "uuid")?.to_owned();
    let cipher = helpers::required_str(obj, "security", "security")?.to_owned();
    let alter_id = helpers::optional_u32(obj, "alter_id", "alter_id")?.unwrap_or(0);
    let global_padding = helpers::optional_bool(obj, "global_padding", "global_padding")?;
    let authenticated_length =
        helpers::optional_bool(obj, "authenticated_length", "authenticated_length")?;
    let packet_encoding =
        helpers::optional_str(obj, "packet_encoding", "packet_encoding")?.map(str::to_owned);
    let finalmask_obj = helpers::optional_object(obj, "finalmask", "finalmask")?;
    let transport = if let Some(t_obj) = helpers::optional_object(obj, "transport", "transport")? {
        let t_type = helpers::required_str(t_obj, "type", "transport.type")?;
        if let Some(base) = sb_transport::parse_base_transport(t_type, t_obj, "transport")? {
            if finalmask_obj.is_some() {
                hooks.reject_finalmask()?;
            }
            Some(base)
        } else {
            Some(hooks.parse_vmess_transport(t_type, t_obj, finalmask_obj)?)
        }
    } else {
        if finalmask_obj.is_some() {
            hooks.reject_finalmask()?;
        }
        None
    };
    let multiplex = sb_transport::parse_multiplex(obj)?;
    let tls = sb_tls::parse_tls_opt(obj, "tls", "tls")?;

    node_with_dial(
        tag,
        IrProtocol::Vmess(Box::new(VmessProxy {
            server,
            port,
            uuid,
            alter_id,
            cipher,
            global_padding,
            authenticated_length,
            packet_encoding,
            transport,
            tls,
            multiplex,
        })),
        obj,
        true,
    )
}

fn emit_vmess<H: DialectHooks>(
    node: &IrNode,
    proxy: &VmessProxy,
    options: &EmitOptions,
    hooks: &H,
) -> Result<Map<String, Value>, FieldError> {
    let mut out = server_header("vmess", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, true);
    out.insert("uuid".to_owned(), Value::String(proxy.uuid.clone()));
    out.insert("security".to_owned(), Value::String(proxy.cipher.clone()));
    out.insert("alter_id".to_owned(), Value::Number(proxy.alter_id.into()));
    sb_common::insert_bool(&mut out, "global_padding", proxy.global_padding);
    sb_common::insert_bool(&mut out, "authenticated_length", proxy.authenticated_length);
    sb_common::insert_str(
        &mut out,
        "packet_encoding",
        proxy.packet_encoding.as_deref(),
    );
    if let Some(transport) = &proxy.transport {
        if let Some(base) = sb_transport::emit_base_transport(transport) {
            out.insert("transport".to_owned(), base);
        } else {
            let (transport_val, finalmask_val) = hooks.emit_vmess_transport(proxy, transport)?;
            out.insert("transport".to_owned(), transport_val);
            helpers::insert_if_some(&mut out, "finalmask", finalmask_val);
        }
    }
    helpers::insert_if_some(
        &mut out,
        "multiplex",
        proxy
            .multiplex
            .as_ref()
            .and_then(sb_transport::emit_multiplex),
    );
    if let Some(tls) = &proxy.tls
        && tls.enabled
    {
        out.insert("tls".to_owned(), sb_tls::emit_tls(tls));
    }
    Ok(out)
}

fn parse_vless<H: DialectHooks>(
    tag: &str,
    obj: &Map<String, Value>,
    hooks: &H,
) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let uuid = helpers::required_str(obj, "uuid", "uuid")?.to_owned();
    let flow = helpers::optional_str(obj, "flow", "flow")?.map(str::to_owned);
    let encryption = match helpers::optional_str(obj, "encryption", "encryption")? {
        Some(raw) => hooks.parse_vless_encryption(raw)?,
        None => None,
    };
    let packet_encoding =
        helpers::optional_str(obj, "packet_encoding", "packet_encoding")?.map(str::to_owned);
    let transport = match helpers::optional_object(obj, "transport", "transport")? {
        Some(t_obj) => {
            let t_type = helpers::required_str(t_obj, "type", "transport.type")?;
            match sb_transport::parse_base_transport(t_type, t_obj, "transport")? {
                Some(base) => Some(base),
                None => Some(hooks.parse_vless_transport(t_type, t_obj)?),
            }
        }
        None => None,
    };
    let multiplex = sb_transport::parse_multiplex(obj)?;
    let tls = sb_tls::parse_tls_opt(obj, "tls", "tls")?;

    node_with_dial(
        tag,
        IrProtocol::Vless(Box::new(VlessProxy {
            server,
            port,
            uuid,
            flow,
            encryption,
            packet_encoding,
            client_version: None,
            transport,
            tls,
            multiplex,
        })),
        obj,
        true,
    )
}

fn emit_vless<H: DialectHooks>(
    node: &IrNode,
    proxy: &VlessProxy,
    options: &EmitOptions,
    hooks: &H,
) -> Result<Map<String, Value>, FieldError> {
    let encryption = match proxy.encryption.as_deref() {
        Some(enc) => hooks.emit_vless_encryption(enc)?,
        None => None,
    };
    let transport = match &proxy.transport {
        Some(t) => match sb_transport::emit_base_transport(t) {
            Some(base) => Some(base),
            None => Some(hooks.emit_vless_transport(proxy, t)?),
        },
        None => None,
    };

    let mut out = server_header("vless", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, true);
    out.insert("uuid".to_owned(), Value::String(proxy.uuid.clone()));
    sb_common::insert_str(&mut out, "flow", proxy.flow.as_deref());
    sb_common::insert_str(&mut out, "encryption", encryption.as_deref());
    sb_common::insert_str(
        &mut out,
        "packet_encoding",
        proxy.packet_encoding.as_deref(),
    );
    helpers::insert_if_some(&mut out, "transport", transport);
    helpers::insert_if_some(
        &mut out,
        "multiplex",
        proxy
            .multiplex
            .as_ref()
            .and_then(sb_transport::emit_multiplex),
    );
    if let Some(tls) = &proxy.tls
        && tls.enabled
    {
        out.insert("tls".to_owned(), sb_tls::emit_tls(tls));
    }
    Ok(out)
}

fn parse_trojan(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let password = helpers::required_str(obj, "password", "password")?.to_owned();
    let transport = match helpers::optional_object(obj, "transport", "transport")? {
        Some(t_obj) => {
            let t_type = helpers::required_str(t_obj, "type", "transport.type")?;
            sb_transport::parse_base_transport(t_type, t_obj, "transport")?
                .ok_or_else(|| {
                    FieldError::field(
                        "transport.type",
                        format!("unsupported trojan transport \"{t_type}\""),
                    )
                })?
                .into()
        }
        None => None,
    };
    let multiplex = sb_transport::parse_multiplex(obj)?;
    let tls = sb_tls::parse_tls_opt(obj, "tls", "tls")?;

    node_with_dial(
        tag,
        IrProtocol::Trojan(Box::new(TrojanProxy {
            server,
            port,
            password,
            transport,
            tls,
            multiplex,
        })),
        obj,
        true,
    )
}

fn emit_trojan(
    node: &IrNode,
    proxy: &TrojanProxy,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    let transport = match &proxy.transport {
        Some(t) => Some(sb_transport::emit_base_transport(t).ok_or_else(|| {
            FieldError::new(format!(
                "trojan does not support transport \"{}\"",
                sb_common::transport_name(t)
            ))
        })?),
        None => None,
    };
    let mut out = server_header("trojan", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, true);
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));
    helpers::insert_if_some(&mut out, "transport", transport);
    helpers::insert_if_some(
        &mut out,
        "multiplex",
        proxy
            .multiplex
            .as_ref()
            .and_then(sb_transport::emit_multiplex),
    );
    if let Some(tls) = &proxy.tls
        && tls.enabled
    {
        out.insert("tls".to_owned(), sb_tls::emit_tls(tls));
    }
    Ok(out)
}

fn parse_hysteria(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let up = helpers::required_str(obj, "up", "up")?.to_owned();
    let down = helpers::required_str(obj, "down", "down")?.to_owned();
    let obfs = helpers::optional_str(obj, "obfs", "obfs")?.map(str::to_owned);
    let auth_str = helpers::optional_str(obj, "auth_str", "auth_str")?.map(str::to_owned);
    let tls = sb_tls::parse_tls_opt(obj, "tls", "tls")?.unwrap_or_default();

    node_with_dial(
        tag,
        IrProtocol::Hysteria(HysteriaProxy {
            server,
            port,
            protocol: None,
            up,
            down,
            obfs,
            auth_str,
            tls,
        }),
        obj,
        true,
    )
}

fn emit_hysteria(
    node: &IrNode,
    proxy: &HysteriaProxy,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    if let Some(proto) = proxy.protocol.as_deref()
        && proto != "udp"
    {
        return Err(FieldError::new(format!(
            "sing-box does not support the Hysteria protocol \"{proto}\""
        )));
    }
    let mut out = server_header("hysteria", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, true);
    out.insert("up".to_owned(), Value::String(proxy.up.clone()));
    out.insert("down".to_owned(), Value::String(proxy.down.clone()));
    sb_common::insert_str(&mut out, "obfs", proxy.obfs.as_deref());
    sb_common::insert_str(&mut out, "auth_str", proxy.auth_str.as_deref());
    out.insert("tls".to_owned(), sb_tls::emit_tls(&proxy.tls));
    Ok(out)
}

fn parse_hysteria2(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let mut server_ports = Vec::new();
    if let Some(raw_ports) = helpers::optional_string_array(obj, "server_ports", "server_ports")? {
        if raw_ports.len() > MAX_SERVER_PORTS {
            return Err(FieldError::field("server_ports", "too many port entries"));
        }
        server_ports.reserve(raw_ports.len());
        for (idx, entry) in raw_ports.iter().enumerate() {
            server_ports.push(sb_common::parse_port_range_colon(
                entry,
                &format!("server_ports.{idx}"),
            )?);
        }
    }
    let hop_interval =
        helpers::optional_str(obj, "hop_interval", "hop_interval")?.map(str::to_owned);
    let up_mbps = helpers::optional_u64(obj, "up_mbps", "up_mbps")?;
    let down_mbps = helpers::optional_u64(obj, "down_mbps", "down_mbps")?;
    let password = helpers::required_str(obj, "password", "password")?.to_owned();
    let obfs_salamander_password =
        if let Some(obfs) = helpers::optional_object(obj, "obfs", "obfs")? {
            let obfs_type = helpers::required_str(obfs, "type", "obfs.type")?;
            if obfs_type != "salamander" {
                return Err(FieldError::field(
                    "obfs.type",
                    format!("unsupported hysteria2 obfs type \"{obfs_type}\""),
                ));
            }
            Some(helpers::required_str(obfs, "password", "obfs.password")?.to_owned())
        } else {
            None
        };
    let tls = sb_tls::parse_tls_opt(obj, "tls", "tls")?.unwrap_or_default();

    node_with_dial(
        tag,
        IrProtocol::Hysteria2(Hysteria2Proxy {
            server,
            port,
            server_ports,
            hop_interval,
            up_mbps,
            down_mbps,
            password,
            obfs_salamander_password,
            tls,
        }),
        obj,
        true,
    )
}

fn emit_hysteria2(
    node: &IrNode,
    proxy: &Hysteria2Proxy,
    options: &EmitOptions,
) -> Map<String, Value> {
    let mut out = server_header("hysteria2", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, true);
    if !proxy.server_ports.is_empty() {
        let ports = proxy
            .server_ports
            .iter()
            .map(|range| Value::String(range.format_colon()))
            .collect();
        out.insert("server_ports".to_owned(), Value::Array(ports));
    }
    sb_common::insert_str(&mut out, "hop_interval", proxy.hop_interval.as_deref());
    helpers::insert_if_some(
        &mut out,
        "up_mbps",
        proxy.up_mbps.map(|v| Value::Number(v.into())),
    );
    helpers::insert_if_some(
        &mut out,
        "down_mbps",
        proxy.down_mbps.map(|v| Value::Number(v.into())),
    );
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));
    if let Some(obfs_pw) = proxy.obfs_salamander_password.as_deref() {
        let mut obfs = Map::new();
        obfs.insert("type".to_owned(), Value::String("salamander".to_owned()));
        obfs.insert("password".to_owned(), Value::String(obfs_pw.to_owned()));
        out.insert("obfs".to_owned(), Value::Object(obfs));
    }
    out.insert("tls".to_owned(), sb_tls::emit_tls(&proxy.tls));
    out
}

fn parse_tuic(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let uuid = helpers::required_str(obj, "uuid", "uuid")?.to_owned();
    let password = helpers::optional_str(obj, "password", "password")?.map(str::to_owned);
    let heartbeat_ms = match helpers::optional_str(obj, "heartbeat", "heartbeat")? {
        Some(raw) => {
            let duration = sb_common::parse_duration(raw, "heartbeat")?;
            let ms = u64::try_from(duration.as_millis())
                .map_err(|_| FieldError::field("heartbeat", "duration exceeds u64 ms"))?;
            Some(ms)
        }
        None => None,
    };
    let zero_rtt_handshake =
        helpers::optional_bool(obj, "zero_rtt_handshake", "zero_rtt_handshake")?;
    let udp_relay_mode = sb_common::optional_enum_str(
        obj,
        "udp_relay_mode",
        "udp_relay_mode",
        TUIC_UDP_RELAY_MODES,
    )?
    .map(str::to_owned);
    let congestion_control = sb_common::optional_enum_str(
        obj,
        "congestion_control",
        "congestion_control",
        TUIC_CONGESTION_CONTROLS,
    )?
    .map(str::to_owned);
    let udp_over_stream = helpers::optional_bool(obj, "udp_over_stream", "udp_over_stream")?;
    if udp_over_stream == Some(true) && udp_relay_mode.is_some() {
        return Err(FieldError::new(
            "tuic cannot combine udp_over_stream with udp_relay_mode",
        ));
    }
    let tls = sb_tls::parse_tls_opt(obj, "tls", "tls")?.unwrap_or_default();

    node_with_dial(
        tag,
        IrProtocol::Tuic(TuicProxy {
            server,
            port,
            uuid,
            password,
            heartbeat_ms,
            zero_rtt_handshake,
            udp_relay_mode,
            congestion_control,
            udp_over_stream,
            tls,
        }),
        obj,
        true,
    )
}

fn emit_tuic(node: &IrNode, proxy: &TuicProxy, options: &EmitOptions) -> Map<String, Value> {
    let mut out = server_header("tuic", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, true);
    out.insert("uuid".to_owned(), Value::String(proxy.uuid.clone()));
    sb_common::insert_str(&mut out, "password", proxy.password.as_deref());
    if let Some(ms) = proxy.heartbeat_ms {
        out.insert(
            "heartbeat".to_owned(),
            Value::String(sb_common::format_ms_as_seconds(ms)),
        );
    }
    if proxy.zero_rtt_handshake == Some(true) {
        out.insert("zero_rtt_handshake".to_owned(), Value::Bool(true));
    }
    // sing-box rejects udp_over_stream combined with udp_relay_mode; UDP-over-stream wins.
    let uos = proxy.udp_over_stream == Some(true);
    if !uos {
        sb_common::insert_str(&mut out, "udp_relay_mode", proxy.udp_relay_mode.as_deref());
    }
    sb_common::insert_str(
        &mut out,
        "congestion_control",
        proxy.congestion_control.as_deref(),
    );
    if uos {
        out.insert("udp_over_stream".to_owned(), Value::Bool(true));
    }
    out.insert("tls".to_owned(), sb_tls::emit_tls(&proxy.tls));
    out
}

fn parse_anytls(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let password = helpers::required_str(obj, "password", "password")?.to_owned();
    let idle_session_check_interval = optional_duration(
        obj,
        "idle_session_check_interval",
        "idle_session_check_interval",
    )?;
    let idle_session_timeout =
        optional_duration(obj, "idle_session_timeout", "idle_session_timeout")?;
    let min_idle_session = helpers::optional_u32(obj, "min_idle_session", "min_idle_session")?;
    let tls = sb_tls::parse_tls_opt(obj, "tls", "tls")?.unwrap_or_default();

    node_with_dial(
        tag,
        IrProtocol::AnyTls(AnyTlsProxy {
            server,
            port,
            password,
            idle_session_check_interval,
            idle_session_timeout,
            min_idle_session,
            tls,
        }),
        obj,
        false,
    )
}

fn emit_anytls(node: &IrNode, proxy: &AnyTlsProxy, options: &EmitOptions) -> Map<String, Value> {
    let mut out = server_header("anytls", &node.tag, &proxy.server, proxy.port);
    // AnyTLS manages its own session pool and sing-box aborts when tcp_fast_open is set.
    dial::emit_dial_fields(&mut out, &node.dial, options, false, false);
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));
    out.insert("tls".to_owned(), sb_tls::emit_tls(&proxy.tls));
    if let Some(interval) = proxy.idle_session_check_interval {
        out.insert(
            "idle_session_check_interval".to_owned(),
            Value::String(sb_common::format_duration(interval)),
        );
    }
    if let Some(timeout) = proxy.idle_session_timeout {
        out.insert(
            "idle_session_timeout".to_owned(),
            Value::String(sb_common::format_duration(timeout)),
        );
    }
    helpers::insert_if_some(
        &mut out,
        "min_idle_session",
        proxy.min_idle_session.map(|v| Value::Number(v.into())),
    );
    out
}

fn parse_ssh(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let username = helpers::required_str(obj, "user", "user")?.to_owned();
    let password = helpers::optional_str(obj, "password", "password")?.map(str::to_owned);
    let private_key = helpers::optional_str(obj, "private_key", "private_key")?.map(str::to_owned);
    let private_key_passphrase =
        helpers::optional_str(obj, "private_key_passphrase", "private_key_passphrase")?
            .map(str::to_owned);
    let host_key = helpers::optional_string_array(obj, "host_key", "host_key")?.unwrap_or_default();
    let host_key_algorithms =
        helpers::optional_string_array(obj, "host_key_algorithms", "host_key_algorithms")?
            .unwrap_or_default();

    node_with_dial(
        tag,
        IrProtocol::Ssh(SshProxy {
            server,
            port,
            username,
            password,
            private_key,
            private_key_passphrase,
            host_key,
            host_key_algorithms,
        }),
        obj,
        false,
    )
}

fn emit_ssh(node: &IrNode, proxy: &SshProxy, options: &EmitOptions) -> Map<String, Value> {
    let mut out = server_header("ssh", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, false);
    out.insert("user".to_owned(), Value::String(proxy.username.clone()));
    sb_common::insert_str(&mut out, "password", proxy.password.as_deref());
    sb_common::insert_str(&mut out, "private_key", proxy.private_key.as_deref());
    sb_common::insert_str(
        &mut out,
        "private_key_passphrase",
        proxy.private_key_passphrase.as_deref(),
    );
    sb_common::insert_string_array(&mut out, "host_key", &proxy.host_key);
    sb_common::insert_string_array(&mut out, "host_key_algorithms", &proxy.host_key_algorithms);
    out
}

fn parse_snell(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let psk = helpers::required_str(obj, "psk", "psk")?.to_owned();
    let version = match obj.get("version").filter(|v| !v.is_null()) {
        Some(raw) => match helpers::parse_u64_exact(raw) {
            Some(4) => 4_u8,
            Some(other) => {
                return Err(FieldError::field(
                    "version",
                    format!("only Snell version 4 is supported, got {other}"),
                ));
            }
            None => return Err(FieldError::field("version", "expected integer version 4")),
        },
        None => {
            return Err(FieldError::field(
                "version",
                "missing required Snell version 4",
            ));
        }
    };
    let reuse = helpers::optional_bool(obj, "reuse", "reuse")?;
    let obfs_mode = sb_common::optional_enum_str(obj, "obfs_mode", "obfs_mode", SNELL_OBFS_MODES)?
        .map(str::to_owned);
    let obfs_host = helpers::optional_str(obj, "obfs_host", "obfs_host")?.map(str::to_owned);

    node_with_dial(
        tag,
        IrProtocol::Snell(SnellProxy {
            server,
            port,
            version,
            psk,
            reuse,
            obfs_mode,
            obfs_host,
            obfs_password: None,
            obfs_version: None,
        }),
        obj,
        true,
    )
}

fn emit_snell(
    node: &IrNode,
    proxy: &SnellProxy,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    if proxy.version != 4 {
        return Err(FieldError::new(format!(
            "sing-box Snell codec only emits version 4, got version {}",
            proxy.version
        )));
    }
    let obfs_mode = match proxy.obfs_mode.as_deref() {
        Some("http") => Some("http"),
        Some("tls") => Some("tls"),
        Some("none") | None => None,
        Some(other) => {
            return Err(FieldError::new(format!(
                "sing-box does not support the Snell obfs mode \"{other}\""
            )));
        }
    };

    let mut out = server_header("snell", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, true);
    out.insert("version".to_owned(), Value::Number(4_u64.into()));
    out.insert("psk".to_owned(), Value::String(proxy.psk.clone()));
    sb_common::insert_bool(&mut out, "reuse", proxy.reuse);
    if let Some(mode) = obfs_mode {
        out.insert("obfs_mode".to_owned(), Value::String(mode.to_owned()));
        sb_common::insert_str(&mut out, "obfs_host", proxy.obfs_host.as_deref());
    }
    Ok(out)
}

fn parse_wireguard<H: DialectHooks>(
    tag: &str,
    obj: &Map<String, Value>,
    hooks: &H,
) -> Result<IrNode, FieldError> {
    if obj.get("awg").is_some_and(|v| !v.is_null()) {
        return Err(FieldError::new(format!(
            "{} does not support AmneziaWG fields on \"wireguard\" endpoints",
            hooks.dialect_name()
        )));
    }
    let proxy = parse_wireguard_base(obj, "pre_shared_key")?;
    node_with_dial(tag, IrProtocol::WireGuard(Box::new(proxy)), obj, false)
}

/// Parses fields shared between upstream `wireguard` and Hiddify `awg` endpoints.
///
/// # Errors
///
/// Returns [`FieldError`] when required fields are missing or peer fields have invalid types.
pub(crate) fn parse_wireguard_base(
    obj: &Map<String, Value>,
    psk_key: &str,
) -> Result<WireGuardProxy, FieldError> {
    let address_cidr =
        helpers::optional_string_array(obj, "address", "address")?.unwrap_or_default();
    if address_cidr.is_empty() {
        return Err(FieldError::field(
            "address",
            "expected non-empty CIDR array",
        ));
    }
    let private_key = helpers::required_str(obj, "private_key", "private_key")?.to_owned();
    let mtu = helpers::optional_u32(obj, "mtu", "mtu")?;
    let raw_peers = obj
        .get("peers")
        .and_then(Value::as_array)
        .ok_or_else(|| FieldError::field("peers", "expected non-empty array"))?;
    if raw_peers.is_empty() {
        return Err(FieldError::field("peers", "expected non-empty array"));
    }

    let mut peers = Vec::with_capacity(raw_peers.len());
    for (idx, item) in raw_peers.iter().enumerate() {
        let path = format!("peers.{idx}");
        let peer_obj = item
            .as_object()
            .ok_or_else(|| FieldError::field(&path, "expected object"))?;
        let server = helpers::optional_str(peer_obj, "address", &format!("{path}.address"))?
            .map(str::to_owned);
        let port = helpers::optional_u16_port(peer_obj, "port", &format!("{path}.port"))?;
        let public_key =
            helpers::required_str(peer_obj, "public_key", &format!("{path}.public_key"))?
                .to_owned();
        let preshared_key = helpers::optional_str(peer_obj, psk_key, &format!("{path}.{psk_key}"))?
            .map(str::to_owned);
        let allowed_ips = helpers::optional_string_array(
            peer_obj,
            "allowed_ips",
            &format!("{path}.allowed_ips"),
        )?
        .unwrap_or_default();
        let persistent_keepalive_interval = match peer_obj
            .get("persistent_keepalive_interval")
            .filter(|v| !v.is_null())
        {
            Some(val) => Some(
                helpers::parse_u64_exact(val)
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| {
                        FieldError::field(
                            &format!("{path}.persistent_keepalive_interval"),
                            "expected u16 integer",
                        )
                    })?,
            ),
            None => None,
        };
        let reserved = match peer_obj.get("reserved").filter(|v| !v.is_null()) {
            Some(val) => {
                let arr = val.as_array().ok_or_else(|| {
                    FieldError::field(&format!("{path}.reserved"), "expected array of bytes")
                })?;
                let mut bytes = Vec::with_capacity(arr.len());
                for (b_idx, b_val) in arr.iter().enumerate() {
                    let byte = helpers::parse_u64_exact(b_val)
                        .and_then(|n| u8::try_from(n).ok())
                        .ok_or_else(|| {
                            FieldError::field(
                                &format!("{path}.reserved.{b_idx}"),
                                "expected byte in 0..=255",
                            )
                        })?;
                    bytes.push(byte);
                }
                Some(bytes)
            }
            None => None,
        };
        peers.push(WireGuardPeer {
            server,
            port,
            public_key,
            preshared_key,
            allowed_ips,
            persistent_keepalive_interval,
            reserved,
        });
    }

    Ok(WireGuardProxy {
        address_cidr,
        private_key,
        mtu,
        peers,
        awg: None,
    })
}

/// Emits fields shared between upstream `wireguard` and Hiddify `awg` endpoints.
pub(crate) fn emit_wireguard_base(
    node: &IrNode,
    proxy: &WireGuardProxy,
    options: &EmitOptions,
    endpoint_type: &str,
    psk_key: &str,
) -> Map<String, Value> {
    let mut out = base_header(endpoint_type, &node.tag);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, false);
    sb_common::insert_string_array(&mut out, "address", &proxy.address_cidr);
    out.insert(
        "private_key".to_owned(),
        Value::String(proxy.private_key.clone()),
    );
    helpers::insert_if_some(&mut out, "mtu", proxy.mtu.map(|v| Value::Number(v.into())));

    let peers = proxy
        .peers
        .iter()
        .map(|peer| {
            let mut p_out = Map::new();
            sb_common::insert_str(&mut p_out, "address", peer.server.as_deref());
            helpers::insert_if_some(
                &mut p_out,
                "port",
                peer.port.map(|v| Value::Number(v.into())),
            );
            p_out.insert(
                "public_key".to_owned(),
                Value::String(peer.public_key.clone()),
            );
            sb_common::insert_str(&mut p_out, psk_key, peer.preshared_key.as_deref());
            let allowed = if peer.allowed_ips.is_empty() {
                DEFAULT_WG_ALLOWED_IPS
                    .iter()
                    .map(|s| Value::String((*s).to_owned()))
                    .collect()
            } else {
                peer.allowed_ips
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect()
            };
            p_out.insert("allowed_ips".to_owned(), Value::Array(allowed));
            helpers::insert_if_some(
                &mut p_out,
                "persistent_keepalive_interval",
                peer.persistent_keepalive_interval
                    .map(|v| Value::Number(v.into())),
            );
            if let Some(reserved) = &peer.reserved
                && !reserved.is_empty()
            {
                p_out.insert(
                    "reserved".to_owned(),
                    Value::Array(reserved.iter().map(|&b| Value::Number(b.into())).collect()),
                );
            }
            Value::Object(p_out)
        })
        .collect();
    out.insert("peers".to_owned(), Value::Array(peers));
    out
}

fn parse_tailscale(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let proxy = TailscaleProxy {
        auth_key: helpers::optional_str(obj, "auth_key", "auth_key")?.map(str::to_owned),
        control_url: helpers::optional_str(obj, "control_url", "control_url")?.map(str::to_owned),
        state_directory: helpers::optional_str(obj, "state_directory", "state_directory")?
            .map(str::to_owned),
        ephemeral: helpers::optional_bool(obj, "ephemeral", "ephemeral")?,
        hostname: helpers::optional_str(obj, "hostname", "hostname")?.map(str::to_owned),
        accept_routes: helpers::optional_bool(obj, "accept_routes", "accept_routes")?,
        exit_node: helpers::optional_str(obj, "exit_node", "exit_node")?.map(str::to_owned),
        exit_node_allow_lan_access: helpers::optional_bool(
            obj,
            "exit_node_allow_lan_access",
            "exit_node_allow_lan_access",
        )?,
    };
    node_with_dial(tag, IrProtocol::Tailscale(proxy), obj, false)
}

fn emit_tailscale(
    node: &IrNode,
    proxy: &TailscaleProxy,
    options: &EmitOptions,
) -> Map<String, Value> {
    let mut out = base_header("tailscale", &node.tag);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, false);
    sb_common::insert_str(&mut out, "auth_key", proxy.auth_key.as_deref());
    sb_common::insert_str(&mut out, "control_url", proxy.control_url.as_deref());
    sb_common::insert_str(
        &mut out,
        "state_directory",
        proxy.state_directory.as_deref(),
    );
    sb_common::insert_bool(&mut out, "ephemeral", proxy.ephemeral);
    sb_common::insert_str(&mut out, "hostname", proxy.hostname.as_deref());
    sb_common::insert_bool(&mut out, "accept_routes", proxy.accept_routes);
    sb_common::insert_str(&mut out, "exit_node", proxy.exit_node.as_deref());
    sb_common::insert_bool(
        &mut out,
        "exit_node_allow_lan_access",
        proxy.exit_node_allow_lan_access,
    );
    out
}

fn parse_openvpn(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::optional_u16_port(obj, "server_port", "server_port")?.unwrap_or(1194);
    let proto =
        sb_common::optional_enum_str(obj, "network", "network", OPENVPN_PROTOS)?.map(str::to_owned);
    let username = helpers::optional_str(obj, "username", "username")?.map(str::to_owned);
    let password = helpers::optional_str(obj, "password", "password")?.map(str::to_owned);

    let (ca_pem, client_certificate_pem, client_key_pem, control_wrap) = if let Some(tls_obj) =
        helpers::optional_object(obj, "tls", "tls")?
    {
        let ca = sb_tls::parse_pem_lines_field(tls_obj, "certificate", "tls.certificate")?;
        let cert =
            sb_tls::parse_pem_lines_field(tls_obj, "client_certificate", "tls.client_certificate")?;
        let key = sb_tls::parse_pem_lines_field(tls_obj, "client_key", "tls.client_key")?;
        let wrap = if let Some(wrap_obj) =
            helpers::optional_object(tls_obj, "control_wrap", "tls.control_wrap")?
        {
            let wrap_type = match helpers::required_str(wrap_obj, "type", "tls.control_wrap.type")?
            {
                "tls_auth" => OpenVpnControlWrapType::TlsAuth,
                "tls_crypt" => OpenVpnControlWrapType::TlsCrypt,
                "tls_crypt_v2" => OpenVpnControlWrapType::TlsCryptV2,
                other => {
                    return Err(FieldError::field(
                        "tls.control_wrap.type",
                        format!("unsupported OpenVPN control_wrap type \"{other}\""),
                    ));
                }
            };
            let key_pem = sb_tls::parse_pem_lines_field(wrap_obj, "key", "tls.control_wrap.key")?;
            let direction =
                helpers::optional_str(wrap_obj, "direction", "tls.control_wrap.direction")?
                    .map(str::to_owned);
            Some(OpenVpnControlWrap {
                wrap_type,
                key_pem,
                direction,
            })
        } else {
            None
        };
        (ca, cert, key, wrap)
    } else {
        (Vec::new(), Vec::new(), Vec::new(), None)
    };

    let data_ciphers =
        helpers::optional_string_array(obj, "data_ciphers", "data_ciphers")?.unwrap_or_default();
    let data_ciphers_fallback =
        helpers::optional_str(obj, "data_ciphers_fallback", "data_ciphers_fallback")?
            .map(str::to_owned);
    let auth = helpers::optional_str(obj, "auth", "auth")?.map(str::to_owned);
    let compression_lzo =
        helpers::optional_str(obj, "compression_lzo", "compression_lzo")?.map(str::to_owned);
    let mtu = helpers::optional_u32(obj, "mtu", "mtu")?;
    let ping_interval = optional_duration(obj, "ping_interval", "ping_interval")?;
    let ping_restart = optional_duration(obj, "ping_restart", "ping_restart")?;
    let handshake_window = optional_duration(obj, "handshake_window", "handshake_window")?;

    // OpenVPN's `network` selects its transport protocol (`proto`), never `udp_enabled`.
    node_with_dial(
        tag,
        IrProtocol::OpenVpn(Box::new(OpenVpnProxy {
            server,
            port,
            dev: None,
            proto,
            username,
            password,
            ca_pem,
            client_certificate_pem,
            client_key_pem,
            control_wrap,
            data_ciphers,
            data_ciphers_fallback,
            auth,
            compression_lzo,
            mtu,
            ping_interval,
            ping_restart,
            handshake_window,
        })),
        obj,
        false,
    )
}

fn emit_openvpn(
    node: &IrNode,
    proxy: &OpenVpnProxy,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    if let Some(device) = proxy.dev.as_deref()
        && device != "tun"
    {
        return Err(FieldError::new(format!(
            "sing-box does not support the OpenVPN device \"{device}\""
        )));
    }
    let mut out = server_header("openvpn-client", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, false);
    sb_common::insert_str(&mut out, "network", proxy.proto.as_deref());
    sb_common::insert_str(&mut out, "username", proxy.username.as_deref());
    sb_common::insert_str(&mut out, "password", proxy.password.as_deref());

    let mut tls_obj = Map::new();
    sb_common::insert_string_array(&mut tls_obj, "certificate", &proxy.ca_pem);
    sb_common::insert_string_array(
        &mut tls_obj,
        "client_certificate",
        &proxy.client_certificate_pem,
    );
    sb_common::insert_string_array(&mut tls_obj, "client_key", &proxy.client_key_pem);
    if let Some(wrap) = &proxy.control_wrap {
        let mut wrap_out = Map::new();
        let wrap_type = match wrap.wrap_type {
            OpenVpnControlWrapType::TlsAuth => "tls_auth",
            OpenVpnControlWrapType::TlsCrypt => "tls_crypt",
            OpenVpnControlWrapType::TlsCryptV2 => "tls_crypt_v2",
        };
        wrap_out.insert("type".to_owned(), Value::String(wrap_type.to_owned()));
        sb_common::insert_string_array(&mut wrap_out, "key", &wrap.key_pem);
        if wrap.wrap_type == OpenVpnControlWrapType::TlsAuth
            && let Some(dir @ ("server" | "client")) = wrap.direction.as_deref()
        {
            wrap_out.insert("direction".to_owned(), Value::String(dir.to_owned()));
        }
        tls_obj.insert("control_wrap".to_owned(), Value::Object(wrap_out));
    }
    out.insert("tls".to_owned(), Value::Object(tls_obj));

    sb_common::insert_string_array(&mut out, "data_ciphers", &proxy.data_ciphers);
    sb_common::insert_str(
        &mut out,
        "data_ciphers_fallback",
        proxy.data_ciphers_fallback.as_deref(),
    );
    sb_common::insert_str(&mut out, "auth", proxy.auth.as_deref());
    sb_common::insert_str(
        &mut out,
        "compression_lzo",
        proxy.compression_lzo.as_deref(),
    );
    helpers::insert_if_some(&mut out, "mtu", proxy.mtu.map(|v| Value::Number(v.into())));
    insert_nonzero_duration(&mut out, "ping_interval", proxy.ping_interval);
    insert_nonzero_duration(&mut out, "ping_restart", proxy.ping_restart);
    insert_nonzero_duration(&mut out, "handshake_window", proxy.handshake_window);
    Ok(out)
}

fn optional_duration(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<Duration>, FieldError> {
    helpers::optional_str(map, key, path)?
        .map(|raw| sb_common::parse_duration(raw, path))
        .transpose()
}

fn insert_nonzero_duration(out: &mut Map<String, Value>, key: &str, value: Option<Duration>) {
    if let Some(duration) = value
        && !duration.is_zero()
    {
        out.insert(
            key.to_owned(),
            Value::String(sb_common::format_duration(duration)),
        );
    }
}
