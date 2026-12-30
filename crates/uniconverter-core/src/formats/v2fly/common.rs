//! Shared JSON field helpers and enum mappings for the V2Fly v5 (`JSONv5`) codec.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::ir::{IpStrategy, MkcpHeader};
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

pub(super) fn insert_u32(out: &mut Map<String, Value>, key: &str, value: Option<u32>) {
    if let Some(v) = value {
        out.insert(key.to_owned(), Value::from(v));
    }
}

pub(super) fn insert_i32(out: &mut Map<String, Value>, key: &str, value: Option<i32>) {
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

pub(super) fn parse_header_list(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<BTreeMap<String, String>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(BTreeMap::new());
    };
    let arr = value
        .as_array()
        .ok_or_else(|| FieldError::field(path, "expected header array"))?;
    let mut out = BTreeMap::new();
    for (idx, item) in arr.iter().enumerate() {
        let entry_path = format!("{path}.{idx}");
        let obj = item
            .as_object()
            .ok_or_else(|| FieldError::field(&entry_path, "expected object"))?;
        let name = helpers::required_str(obj, "key", &format!("{entry_path}.key"))?;
        let val = helpers::required_str(obj, "value", &format!("{entry_path}.value"))?;
        out.insert(name.to_owned(), val.to_owned());
    }
    Ok(out)
}

pub(super) fn emit_header_list(headers: &BTreeMap<String, String>) -> Value {
    let items = headers
        .iter()
        .map(|(k, v)| {
            let mut obj = Map::with_capacity(2);
            obj.insert("key".to_owned(), Value::String(k.clone()));
            obj.insert("value".to_owned(), Value::String(v.clone()));
            Value::Object(obj)
        })
        .collect();
    Value::Array(items)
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

pub(super) fn parse_ss_cipher(raw: &str) -> Result<&'static str, FieldError> {
    match raw.to_ascii_uppercase().as_str() {
        "AES_128_GCM" | "AES-128-GCM" => Ok("aes-128-gcm"),
        "AES_256_GCM" | "AES-256-GCM" => Ok("aes-256-gcm"),
        "CHACHA20_POLY1305" | "CHACHA20-IETF-POLY1305" | "CHACHA20-POLY1305" => {
            Ok("chacha20-ietf-poly1305")
        }
        "NONE" | "PLAIN" => Ok("none"),
        _ => Err(FieldError::field(
            "settings.method",
            format!("unsupported V2Fly v5 Shadowsocks cipher \"{raw}\""),
        )),
    }
}

pub(super) fn emit_ss_cipher(raw: &str) -> Option<&'static str> {
    match raw.to_ascii_lowercase().as_str() {
        "aes-128-gcm" | "aes_128_gcm" => Some("AES_128_GCM"),
        "aes-256-gcm" | "aes_256_gcm" => Some("AES_256_GCM"),
        "chacha20-ietf-poly1305" | "chacha20-poly1305" | "chacha20_poly1305" => {
            Some("CHACHA20_POLY1305")
        }
        "none" => Some("NONE"),
        _ => None,
    }
}

pub(super) fn parse_utls_imitate(raw: &str) -> Result<&'static str, FieldError> {
    match raw {
        "chrome_auto" | "chrome" => Ok("chrome"),
        "firefox_auto" | "firefox" => Ok("firefox"),
        "safari_auto" | "safari" => Ok("safari"),
        "ios_auto" | "ios" => Ok("ios"),
        "edge_auto" | "edge" => Ok("edge"),
        "360_auto" | "360" => Ok("360"),
        "qq_auto" | "qq" => Ok("qq"),
        "android_11_okhttp" | "android" => Ok("android"),
        "randomized" | "random" => Ok("randomized"),
        other => Err(FieldError::field(
            "securitySettings.imitate",
            format!("unsupported V2Fly uTLS imitate profile \"{other}\""),
        )),
    }
}

pub(super) fn emit_utls_imitate(raw: &str) -> Option<&'static str> {
    match raw {
        "chrome" | "chrome_auto" => Some("chrome_auto"),
        "firefox" | "firefox_auto" => Some("firefox_auto"),
        "safari" | "safari_auto" => Some("safari_auto"),
        "ios" | "ios_auto" => Some("ios_auto"),
        "edge" | "edge_auto" => Some("edge_auto"),
        "360" | "360_auto" => Some("360_auto"),
        "qq" | "qq_auto" => Some("qq_auto"),
        "android" | "android_11_okhttp" => Some("android_11_okhttp"),
        "random" | "randomized" => Some("randomized"),
        _ => None,
    }
}

pub(super) fn parse_ip_strategy(raw: &str) -> Result<Option<IpStrategy>, FieldError> {
    match raw {
        "AsIs" | "" => Ok(None),
        "UseIP" | "UseIp" => Ok(Some(IpStrategy::Dual)),
        "UseIP4" | "UseIPv4" => Ok(Some(IpStrategy::Ipv4Only)),
        "UseIP6" | "UseIPv6" => Ok(Some(IpStrategy::Ipv6Only)),
        other => Err(FieldError::new(format!(
            "unsupported V2Fly domainStrategy \"{other}\""
        ))),
    }
}

pub(super) const fn emit_ip_strategy(strategy: IpStrategy) -> Option<&'static str> {
    match strategy {
        IpStrategy::Dual => Some("UseIP"),
        IpStrategy::Ipv4Only => Some("UseIP4"),
        IpStrategy::Ipv6Only => Some("UseIP6"),
        IpStrategy::PreferIpv4 | IpStrategy::PreferIpv6 => None,
    }
}

pub(super) fn parse_mkcp_header(raw: &str) -> Option<MkcpHeader> {
    match raw {
        "srtp" => Some(MkcpHeader::Srtp),
        "utp" => Some(MkcpHeader::Utp),
        "wechat-video" | "wechat" => Some(MkcpHeader::WechatVideo),
        "dtls" => Some(MkcpHeader::Dtls),
        "wireguard" => Some(MkcpHeader::Wireguard),
        "dns" => Some(MkcpHeader::Dns),
        _ => None,
    }
}
