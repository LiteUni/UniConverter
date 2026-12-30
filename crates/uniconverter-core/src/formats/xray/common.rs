//! Shared JSON field helpers and enum mappings for the Xray codec.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::ir::{IpStrategy, MkcpHeader, RangeOrInt};
use crate::wire::helpers::{self, FieldError};

pub(super) fn non_empty_str(value: &str) -> Option<&str> {
    (!value.is_empty()).then_some(value)
}

pub(super) fn optional_non_empty_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<&'a str>, FieldError> {
    Ok(helpers::optional_str(map, key, path)?.and_then(non_empty_str))
}

pub(super) fn insert_str(out: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(s) = value.filter(|s| !s.is_empty()) {
        out.insert(key.to_owned(), Value::String(s.to_owned()));
    }
}

pub(super) fn insert_bool(out: &mut Map<String, Value>, key: &str, value: Option<bool>) {
    if let Some(v) = value {
        out.insert(key.to_owned(), Value::Bool(v));
    }
}

pub(super) fn insert_u16(out: &mut Map<String, Value>, key: &str, value: Option<u16>) {
    if let Some(v) = value {
        out.insert(key.to_owned(), Value::from(v));
    }
}

pub(super) fn insert_u32(out: &mut Map<String, Value>, key: &str, value: Option<u32>) {
    if let Some(v) = value {
        out.insert(key.to_owned(), Value::from(v));
    }
}

pub(super) fn insert_u64(out: &mut Map<String, Value>, key: &str, value: Option<u64>) {
    if let Some(v) = value {
        out.insert(key.to_owned(), Value::from(v));
    }
}

pub(super) fn insert_i32(out: &mut Map<String, Value>, key: &str, value: Option<i32>) {
    if let Some(v) = value {
        out.insert(key.to_owned(), Value::from(v));
    }
}

pub(super) fn insert_i64(out: &mut Map<String, Value>, key: &str, value: Option<i64>) {
    if let Some(v) = value {
        out.insert(key.to_owned(), Value::from(v));
    }
}

pub(super) fn insert_string_vec(out: &mut Map<String, Value>, key: &str, items: &[String]) {
    if !items.is_empty() {
        out.insert(
            key.to_owned(),
            Value::Array(items.iter().cloned().map(Value::String).collect()),
        );
    }
}

pub(super) fn has_header_case_insensitive(headers: &BTreeMap<String, String>, name: &str) -> bool {
    headers.keys().any(|k| k.eq_ignore_ascii_case(name))
}

pub(super) fn take_host_header(
    headers: &BTreeMap<String, String>,
) -> (Option<String>, BTreeMap<String, String>) {
    let mut host = None;
    let mut rest = BTreeMap::new();
    for (k, v) in headers {
        if host.is_none() && k.eq_ignore_ascii_case("host") {
            host = Some(v.clone());
        } else {
            rest.insert(k.clone(), v.clone());
        }
    }
    (host, rest)
}

pub(super) fn emit_header_map(headers: &BTreeMap<String, String>) -> Value {
    let mut map = Map::with_capacity(headers.len());
    for (k, v) in headers {
        map.insert(k.clone(), Value::String(v.clone()));
    }
    Value::Object(map)
}

pub(super) fn parse_string_or_vec_header_map(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<BTreeMap<String, Vec<String>>, FieldError> {
    let Some(obj) = helpers::optional_object(map, key, path)? else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        match v {
            Value::String(s) => {
                out.insert(k.clone(), vec![s.clone()]);
            }
            Value::Array(items) => {
                let mut values = Vec::with_capacity(items.len());
                for (idx, item) in items.iter().enumerate() {
                    let s = item.as_str().ok_or_else(|| {
                        FieldError::field(&format!("{path}.{k}.{idx}"), "expected string")
                    })?;
                    values.push(s.to_owned());
                }
                out.insert(k.clone(), values);
            }
            _ => {
                return Err(FieldError::field(
                    &format!("{path}.{k}"),
                    "expected string or array of strings",
                ));
            }
        }
    }
    Ok(out)
}

pub(super) fn parse_string_or_vec(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Vec<String>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    match value {
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    FieldError::field(&format!("{path}.{idx}"), "expected string")
                })?;
                out.push(s.to_owned());
            }
            Ok(out)
        }
        _ => Err(FieldError::field(
            path,
            "expected string or array of strings",
        )),
    }
}

pub(super) fn optional_range_or_int(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<RangeOrInt>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match value {
        Value::String(s) => Ok(non_empty_str(s).map(|raw| RangeOrInt::Range(raw.to_owned()))),
        Value::Number(_) => helpers::parse_u64_exact(value)
            .map(|n| Some(RangeOrInt::Int(n)))
            .ok_or_else(|| {
                FieldError::field(path, "expected non-negative integer or range string")
            }),
        _ => Err(FieldError::field(
            path,
            "expected non-negative integer or range string",
        )),
    }
}

pub(super) fn emit_range_or_int(value: &RangeOrInt) -> Value {
    match value {
        RangeOrInt::Int(n) => Value::from(*n),
        RangeOrInt::Range(raw) => Value::String(raw.clone()),
    }
}

pub(super) fn parse_byte_array(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<Vec<u8>>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let arr = value
        .as_array()
        .ok_or_else(|| FieldError::field(path, "expected byte array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let byte = helpers::parse_u64_exact(item)
            .and_then(|n| u8::try_from(n).ok())
            .ok_or_else(|| FieldError::field(&format!("{path}.{idx}"), "expected u8 integer"))?;
        out.push(byte);
    }
    Ok(Some(out))
}

pub(super) fn parse_ip_strategy(raw: &str) -> Result<Option<IpStrategy>, FieldError> {
    match raw {
        "AsIs" | "" => Ok(None),
        "UseIP" | "UseIp" | "ForceIP" | "ForceIp" => Ok(Some(IpStrategy::Dual)),
        "UseIPv4" | "ForceIPv4" => Ok(Some(IpStrategy::Ipv4Only)),
        "UseIPv6" | "ForceIPv6" => Ok(Some(IpStrategy::Ipv6Only)),
        "UseIPv4v6" | "ForceIPv4v6" => Ok(Some(IpStrategy::PreferIpv4)),
        "UseIPv6v4" | "ForceIPv6v4" => Ok(Some(IpStrategy::PreferIpv6)),
        other => Err(FieldError::new(format!(
            "unsupported domainStrategy \"{other}\""
        ))),
    }
}

pub(super) const fn emit_ip_strategy(strategy: IpStrategy) -> &'static str {
    match strategy {
        IpStrategy::Dual => "UseIP",
        IpStrategy::Ipv4Only => "UseIPv4",
        IpStrategy::Ipv6Only => "UseIPv6",
        IpStrategy::PreferIpv4 => "UseIPv4v6",
        IpStrategy::PreferIpv6 => "UseIPv6v4",
    }
}

pub(super) fn parse_mkcp_header(raw: &str) -> Option<MkcpHeader> {
    match raw {
        "srtp" | "header-srtp" => Some(MkcpHeader::Srtp),
        "utp" | "header-utp" => Some(MkcpHeader::Utp),
        "wechat-video" | "wechat" | "header-wechat" | "header-wechat-video" => {
            Some(MkcpHeader::WechatVideo)
        }
        "dtls" | "header-dtls" => Some(MkcpHeader::Dtls),
        "wireguard" | "header-wireguard" => Some(MkcpHeader::Wireguard),
        "dns" | "header-dns" => Some(MkcpHeader::Dns),
        _ => None,
    }
}

pub(super) fn parse_endpoint(
    endpoint: &str,
    path: &str,
) -> Result<(Option<String>, Option<u16>), FieldError> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Ok((None, None));
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once("]:")
            .ok_or_else(|| FieldError::field(path, "invalid bracketed IPv6 endpoint"))?
    } else {
        trimmed
            .rsplit_once(':')
            .ok_or_else(|| FieldError::field(path, "expected host:port endpoint"))?
    };
    if host.is_empty() {
        return Err(FieldError::field(path, "endpoint host is empty"));
    }
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| FieldError::field(path, "endpoint port must be in 1..=65535"))?;
    Ok((Some(host.to_owned()), Some(port)))
}

pub(super) fn format_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(super) fn parse_optional_u16(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<u16>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    helpers::parse_u64_exact(value)
        .and_then(|n| u16::try_from(n).ok())
        .map(Some)
        .ok_or_else(|| FieldError::field(path, "expected u16 integer"))
}
