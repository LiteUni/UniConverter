//! Shared field validation and output-building helpers for standard protocol converters.

use serde_json::{Map, Value};

use crate::common::{self, dial};
use crate::protocols::ProtocolError;

const IP_VERSIONS: &[&str] = &["dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"];
const TRANSPORT_NETWORKS: &[&str] = &["ws", "h2", "http", "grpc", "tcp"];

pub(super) fn optional_enum<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
    allowed: &[&str],
) -> Result<Option<&'a str>, ProtocolError> {
    let Some(value) = common::optional_str(map, key, path)? else {
        return Ok(None);
    };
    if allowed.contains(&value) {
        Ok(Some(value))
    } else {
        Err(ProtocolError::field(
            path,
            format!("unsupported value \"{value}\""),
        ))
    }
}

pub(super) fn required_enum<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
    allowed: &[&str],
) -> Result<&'a str, ProtocolError> {
    optional_enum(map, key, path, allowed)?
        .ok_or_else(|| ProtocolError::field(path, "missing required string"))
}

pub(super) fn required_number(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Value, ProtocolError> {
    common::optional_number(map, key, path)?
        .ok_or_else(|| ProtocolError::field(path, "missing required number"))
}

/// Coerces an optional field using JavaScript `Number()` rules, treating `null` as absent.
pub(super) fn coerce_optional_number(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<f64>, ProtocolError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let parsed = match value {
        Value::Number(num) => num.as_f64(),
        Value::Bool(flag) => Some(if *flag { 1.0 } else { 0.0 }),
        Value::String(text) => parse_js_number(text),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    };
    match parsed {
        Some(num) if num.is_finite() => Ok(Some(if num == 0.0 { 0.0 } else { num })),
        _ => Err(ProtocolError::field(path, "expected number")),
    }
}

fn parse_js_number(text: &str) -> Option<f64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(0.0);
    }
    trimmed.parse::<f64>().ok().filter(|val| val.is_finite())
}

pub(super) fn format_js_number(value: f64) -> String {
    let normalized = if value == 0.0 { 0.0 } else { value };
    format!("{normalized}")
}

pub(super) fn format_duration_seconds(value: &Value, omit_zero: bool) -> Option<String> {
    if let Some(int) = value.as_u64() {
        return (!(omit_zero && int == 0)).then(|| format!("{int}s"));
    }
    if let Some(int) = value.as_i64() {
        return (!(omit_zero && int == 0)).then(|| format!("{int}s"));
    }
    let float = value.as_f64()?;
    if omit_zero && float == 0.0 {
        return None;
    }
    Some(format!("{}s", format_js_number(float)))
}

pub(super) fn validate_dial_fields(proxy: &Map<String, Value>) -> Result<(), ProtocolError> {
    validate_udp_and_ip_version(proxy)?;
    common::optional_bool(proxy, "tfo", "tfo")?;
    common::optional_bool(proxy, "mptcp", "mptcp")?;
    common::optional_str(proxy, "interface-name", "interface-name")?;
    common::optional_number(proxy, "routing-mark", "routing-mark")?;
    common::optional_str(proxy, "dialer-proxy", "dialer-proxy")?;
    Ok(())
}

pub(super) fn validate_udp_and_ip_version(proxy: &Map<String, Value>) -> Result<(), ProtocolError> {
    common::optional_bool(proxy, "udp", "udp")?;
    optional_enum(proxy, "ip-version", "ip-version", IP_VERSIONS)?;
    Ok(())
}

/// Validates TLS fields present in `ClashProxyBaseTLS` that `common::tls::convert_tls` skips.
pub(super) fn validate_base_tls_extras(proxy: &Map<String, Value>) -> Result<bool, ProtocolError> {
    let tls_enabled = common::optional_bool(proxy, "tls", "tls")?.unwrap_or(false);
    if let Some(reality) = common::optional_object(proxy, "reality-opts", "reality-opts")? {
        common::optional_str(reality, "spider-x", "reality-opts.spider-x")?;
    }
    if let Some(ech) = common::optional_object(proxy, "ech-opts", "ech-opts")? {
        common::optional_str(ech, "query-server-name", "ech-opts.query-server-name")?;
    }
    Ok(tls_enabled)
}

/// Validates TLS fields checked by `common::tls::convert_tls` without building a TLS object.
pub(super) fn validate_tls_body(proxy: &Map<String, Value>) -> Result<(), ProtocolError> {
    common::optional_bool(proxy, "skip-cert-verify", "skip-cert-verify")?;
    common::optional_string_array(proxy, "alpn", "alpn")?;
    common::optional_str(proxy, "servername", "servername")?;
    common::optional_str(proxy, "sni", "sni")?;
    common::optional_str(proxy, "fingerprint", "fingerprint")?;
    common::optional_str(proxy, "client-fingerprint", "client-fingerprint")?;
    common::optional_str(proxy, "certificate", "certificate")?;
    common::optional_str(proxy, "private-key", "private-key")?;
    if let Some(reality) = common::optional_object(proxy, "reality-opts", "reality-opts")? {
        common::required_str(reality, "public-key", "reality-opts.public-key")?;
        common::optional_str(reality, "short-id", "reality-opts.short-id")?;
    }
    if let Some(ech) = common::optional_object(proxy, "ech-opts", "ech-opts")? {
        common::required_bool(ech, "enable", "ech-opts.enable")?;
        common::optional_str(ech, "config", "ech-opts.config")?;
    }
    Ok(())
}

/// Validates every `ClashProxyBaseTLS` field without constructing a sing-box TLS object.
pub(super) fn validate_all_tls_fields(proxy: &Map<String, Value>) -> Result<bool, ProtocolError> {
    let tls_enabled = validate_base_tls_extras(proxy)?;
    validate_tls_body(proxy)?;
    Ok(tls_enabled)
}

/// Validates `ClashProxyBaseTransport` fields not checked by `common::transport::convert_transport`.
pub(super) fn validate_base_transport_extras(
    proxy: &Map<String, Value>,
) -> Result<(), ProtocolError> {
    validate_base_tls_extras(proxy)?;
    optional_enum(proxy, "network", "network", TRANSPORT_NETWORKS)?;
    if let Some(ws_opts) = common::optional_object(proxy, "ws-opts", "ws-opts")? {
        common::optional_number(ws_opts, "max-early-data", "ws-opts.max-early-data")?;
        common::optional_str(
            ws_opts,
            "early-data-header-name",
            "ws-opts.early-data-header-name",
        )?;
        common::optional_bool(
            ws_opts,
            "v2ray-http-upgrade-fast-open",
            "ws-opts.v2ray-http-upgrade-fast-open",
        )?;
    }
    Ok(())
}

pub(super) fn build_outbound_header(
    proxy: &Map<String, Value>,
    singbox_type: &str,
) -> Result<Map<String, Value>, ProtocolError> {
    let name = common::required_str(proxy, "name", "name")?;
    let server = common::required_str(proxy, "server", "server")?;
    let port = required_number(proxy, "port", "port")?;
    validate_udp_and_ip_version(proxy)?;

    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String(singbox_type.to_owned()));
    out.insert("tag".to_owned(), Value::String(name.to_owned()));
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    out.insert("server_port".to_owned(), port);
    dial::insert_dial_fields(&mut out, proxy)?;
    Ok(out)
}

pub(super) fn build_dial_only_header(
    proxy: &Map<String, Value>,
    singbox_type: &str,
) -> Result<Map<String, Value>, ProtocolError> {
    let name = common::required_str(proxy, "name", "name")?;
    validate_udp_and_ip_version(proxy)?;

    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String(singbox_type.to_owned()));
    out.insert("tag".to_owned(), Value::String(name.to_owned()));
    dial::insert_dial_fields(&mut out, proxy)?;
    Ok(out)
}

pub(super) fn insert_optional_str(
    out: &mut Map<String, Value>,
    out_key: &str,
    proxy: &Map<String, Value>,
    in_key: &str,
) -> Result<(), ProtocolError> {
    if let Some(value) = common::optional_str(proxy, in_key, in_key)? {
        out.insert(out_key.to_owned(), Value::String(value.to_owned()));
    }
    Ok(())
}

pub(super) fn insert_optional_bool(
    out: &mut Map<String, Value>,
    out_key: &str,
    proxy: &Map<String, Value>,
    in_key: &str,
) -> Result<(), ProtocolError> {
    if let Some(value) = common::optional_bool(proxy, in_key, in_key)? {
        out.insert(out_key.to_owned(), Value::Bool(value));
    }
    Ok(())
}

pub(super) fn insert_optional_number(
    out: &mut Map<String, Value>,
    out_key: &str,
    proxy: &Map<String, Value>,
    in_key: &str,
) -> Result<(), ProtocolError> {
    common::insert_if_some(
        out,
        out_key,
        common::optional_number(proxy, in_key, in_key)?,
    );
    Ok(())
}

pub(super) fn insert_optional_string_array(
    out: &mut Map<String, Value>,
    out_key: &str,
    proxy: &Map<String, Value>,
    in_key: &str,
) -> Result<(), ProtocolError> {
    if let Some(values) = common::optional_string_array(proxy, in_key, in_key)? {
        out.insert(
            out_key.to_owned(),
            Value::Array(values.into_iter().map(Value::String).collect()),
        );
    }
    Ok(())
}

/// Maps optional `username` and `password`, dropping `password` when `username` is absent.
pub(super) fn insert_optional_auth(
    out: &mut Map<String, Value>,
    proxy: &Map<String, Value>,
) -> Result<(), ProtocolError> {
    let username = common::optional_str(proxy, "username", "username")?;
    let password = common::optional_str(proxy, "password", "password")?;
    if let Some(user) = username {
        out.insert("username".to_owned(), Value::String(user.to_owned()));
        if let Some(pass) = password {
            out.insert("password".to_owned(), Value::String(pass.to_owned()));
        }
    }
    Ok(())
}
