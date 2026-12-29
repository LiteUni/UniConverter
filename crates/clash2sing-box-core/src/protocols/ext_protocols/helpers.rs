//! Shared validation and JSON construction helpers for extended protocol converters.

use serde_json::{Map, Number, Value};

use crate::common::{
    insert_if_some, normalize_number, optional_bool, optional_number, optional_object,
    optional_str, optional_string_array, optional_string_map, required_bool, required_str,
};
use crate::protocols::ProtocolError;

const IP_VERSIONS: &[&str] = &["dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"];

pub(super) fn required_min_len_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
    min_len: usize,
) -> Result<&'a str, ProtocolError> {
    let value = required_str(map, key, path)?;
    if value.chars().count() < min_len {
        return Err(ProtocolError::field(
            path,
            format!("string must have length >= {min_len}"),
        ));
    }
    Ok(value)
}

pub(super) fn optional_enum_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
    allowed: &[&str],
) -> Result<Option<&'a str>, ProtocolError> {
    let Some(value) = optional_str(map, key, path)? else {
        return Ok(None);
    };
    if allowed.contains(&value) {
        Ok(Some(value))
    } else {
        Err(ProtocolError::field(
            path,
            format!("invalid value \"{value}\""),
        ))
    }
}

pub(super) fn required_enum_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
    allowed: &[&str],
) -> Result<&'a str, ProtocolError> {
    optional_enum_str(map, key, path, allowed)?
        .ok_or_else(|| ProtocolError::field(path, "missing required string"))
}

pub(super) fn required_number(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Value, ProtocolError> {
    optional_number(map, key, path)?
        .ok_or_else(|| ProtocolError::field(path, "missing required number"))
}

pub(super) fn is_json_integer(value: &Value) -> bool {
    let Some(number) = value.as_number() else {
        return false;
    };
    if number.is_i64() || number.is_u64() {
        return true;
    }
    number
        .as_f64()
        .is_some_and(|float| float.is_finite() && float.fract() == 0.0)
}

pub(super) fn as_i64_exact(value: &Value) -> Option<i64> {
    if let Some(int) = value.as_i64() {
        return Some(int);
    }
    if let Some(uint) = value.as_u64() {
        return i64::try_from(uint).ok();
    }
    let float = value.as_f64()?;
    if !float.is_finite() || float.fract() != 0.0 {
        return None;
    }
    // Format without fraction so exact f64 integers parse cleanly without lossy `as` casts.
    format!("{float:.0}").parse::<i64>().ok()
}

pub(super) fn optional_int(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<Value>, ProtocolError> {
    let Some(value) = optional_number(map, key, path)? else {
        return Ok(None);
    };
    if is_json_integer(&value) {
        Ok(Some(value))
    } else {
        Err(ProtocolError::field(path, "expected integer"))
    }
}

pub(super) fn optional_positive_int(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<Value>, ProtocolError> {
    let Some(value) = optional_int(map, key, path)? else {
        return Ok(None);
    };
    if value.as_f64().is_some_and(|num| num > 0.0) {
        Ok(Some(value))
    } else {
        Err(ProtocolError::field(path, "expected positive integer"))
    }
}

pub(super) fn optional_int_in_range(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
    min: i64,
    max: i64,
) -> Result<Option<Value>, ProtocolError> {
    let Some(value) = optional_int(map, key, path)? else {
        return Ok(None);
    };
    let Some(int) = as_i64_exact(&value) else {
        return Err(ProtocolError::field(
            path,
            format!("expected integer between {min} and {max}"),
        ));
    };
    if (min..=max).contains(&int) {
        Ok(Some(Value::Number(Number::from(int))))
    } else {
        Err(ProtocolError::field(
            path,
            format!("expected integer between {min} and {max}"),
        ))
    }
}

pub(super) fn optional_string_or_number(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<Value>, ProtocolError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match value {
        Value::Number(num) => Ok(Some(Value::Number(normalize_number(num)))),
        Value::String(_) => Ok(Some(value.clone())),
        _ => Err(ProtocolError::field(path, "expected string or number")),
    }
}

pub(super) fn coerce_required_number(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Value, ProtocolError> {
    let Some(value) = map.get(key) else {
        return Err(ProtocolError::field(path, "missing required number"));
    };
    match value {
        Value::Number(num) => Ok(Value::Number(normalize_number(num))),
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(Value::Number(Number::from(0_u64)));
            }
            if let Ok(int) = trimmed.parse::<i64>() {
                return Ok(Value::Number(Number::from(int)));
            }
            if let Ok(uint) = trimmed.parse::<u64>() {
                return Ok(Value::Number(Number::from(uint)));
            }
            let float = trimmed
                .parse::<f64>()
                .ok()
                .filter(|num| num.is_finite())
                .ok_or_else(|| ProtocolError::field(path, "expected number"))?;
            let number = Number::from_f64(float)
                .ok_or_else(|| ProtocolError::field(path, "expected number"))?;
            Ok(Value::Number(normalize_number(&number)))
        }
        _ => Err(ProtocolError::field(path, "expected number")),
    }
}

pub(super) fn format_json_number(value: &Value) -> String {
    if let Some(int) = as_i64_exact(value) {
        return int.to_string();
    }
    if let Some(int) = value.as_u64() {
        return int.to_string();
    }
    if let Some(float) = value.as_f64()
        && float.is_finite()
        && float.fract() == 0.0
    {
        return format!("{float:.0}");
    }
    value.to_string()
}

pub(super) fn validate_dial_fields(proxy: &Map<String, Value>) -> Result<(), ProtocolError> {
    optional_bool(proxy, "udp", "udp")?;
    optional_enum_str(proxy, "ip-version", "ip-version", IP_VERSIONS)?;
    optional_bool(proxy, "tfo", "tfo")?;
    optional_bool(proxy, "mptcp", "mptcp")?;
    optional_str(proxy, "interface-name", "interface-name")?;
    optional_number(proxy, "routing-mark", "routing-mark")?;
    optional_str(proxy, "dialer-proxy", "dialer-proxy")?;
    Ok(())
}

pub(super) fn validate_reality_opts(
    map: &Map<String, Value>,
    path: &str,
) -> Result<(), ProtocolError> {
    let Some(opts) = optional_object(map, "reality-opts", path)? else {
        return Ok(());
    };
    required_str(opts, "public-key", &format!("{path}.public-key"))?;
    optional_str(opts, "short-id", &format!("{path}.short-id"))?;
    optional_str(opts, "spider-x", &format!("{path}.spider-x"))?;
    Ok(())
}

pub(super) fn validate_ech_opts(map: &Map<String, Value>, path: &str) -> Result<(), ProtocolError> {
    let Some(opts) = optional_object(map, "ech-opts", path)? else {
        return Ok(());
    };
    required_bool(opts, "enable", &format!("{path}.enable"))?;
    optional_str(opts, "config", &format!("{path}.config"))?;
    optional_str(
        opts,
        "query-server-name",
        &format!("{path}.query-server-name"),
    )?;
    Ok(())
}

pub(super) fn validate_tls_fields(proxy: &Map<String, Value>) -> Result<(), ProtocolError> {
    optional_bool(proxy, "tls", "tls")?;
    optional_bool(proxy, "skip-cert-verify", "skip-cert-verify")?;
    optional_string_array(proxy, "alpn", "alpn")?;
    optional_str(proxy, "servername", "servername")?;
    optional_str(proxy, "sni", "sni")?;
    optional_str(proxy, "fingerprint", "fingerprint")?;
    optional_str(proxy, "client-fingerprint", "client-fingerprint")?;
    validate_reality_opts(proxy, "reality-opts")?;
    validate_ech_opts(proxy, "ech-opts")?;
    optional_str(proxy, "certificate", "certificate")?;
    optional_str(proxy, "private-key", "private-key")?;
    Ok(())
}

pub(super) fn validate_transport_option_blocks(
    proxy: &Map<String, Value>,
) -> Result<(), ProtocolError> {
    if let Some(ws) = optional_object(proxy, "ws-opts", "ws-opts")? {
        optional_str(ws, "path", "ws-opts.path")?;
        optional_string_map(ws, "headers", "ws-opts.headers")?;
        optional_number(ws, "max-early-data", "ws-opts.max-early-data")?;
        optional_str(
            ws,
            "early-data-header-name",
            "ws-opts.early-data-header-name",
        )?;
        optional_bool(ws, "v2ray-http-upgrade", "ws-opts.v2ray-http-upgrade")?;
        optional_bool(
            ws,
            "v2ray-http-upgrade-fast-open",
            "ws-opts.v2ray-http-upgrade-fast-open",
        )?;
    }
    if let Some(h2) = optional_object(proxy, "h2-opts", "h2-opts")? {
        optional_string_array(h2, "host", "h2-opts.host")?;
        optional_str(h2, "path", "h2-opts.path")?;
    }
    if let Some(http) = optional_object(proxy, "http-opts", "http-opts")? {
        optional_str(http, "method", "http-opts.method")?;
        optional_string_array(http, "path", "http-opts.path")?;
        if let Some(headers) = optional_object(http, "headers", "http-opts.headers")? {
            for (key, value) in headers {
                let arr = value.as_array().ok_or_else(|| {
                    ProtocolError::field(&format!("http-opts.headers.{key}"), "expected array")
                })?;
                for (idx, item) in arr.iter().enumerate() {
                    item.as_str().ok_or_else(|| {
                        ProtocolError::field(
                            &format!("http-opts.headers.{key}.{idx}"),
                            "expected string",
                        )
                    })?;
                }
            }
        }
    }
    if let Some(grpc) = optional_object(proxy, "grpc-opts", "grpc-opts")? {
        optional_str(grpc, "grpc-service-name", "grpc-opts.grpc-service-name")?;
    }
    Ok(())
}

pub(super) fn insert_str(out: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    insert_if_some(out, key, value.map(|s| Value::String(s.to_owned())));
}

pub(super) fn insert_bool(out: &mut Map<String, Value>, key: &str, value: Option<bool>) {
    insert_if_some(out, key, value.map(Value::Bool));
}

pub(super) fn insert_true(out: &mut Map<String, Value>, key: &str, value: Option<bool>) {
    if value == Some(true) {
        out.insert(key.to_owned(), Value::Bool(true));
    }
}

pub(super) fn insert_string_array(
    out: &mut Map<String, Value>,
    key: &str,
    value: Option<Vec<String>>,
) {
    insert_if_some(
        out,
        key,
        value.map(|items| Value::Array(items.into_iter().map(Value::String).collect())),
    );
}
