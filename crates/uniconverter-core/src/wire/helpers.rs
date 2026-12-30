//! Typed field readers and numeric normalization helpers for JSON/YAML objects.

use std::collections::BTreeMap;

use serde_json::{Map, Number, Value};
use thiserror::Error;

/// Error raised when a wire-format field has an invalid type or out-of-range value.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct FieldError {
    /// Field-qualified error message.
    pub message: String,
}

impl FieldError {
    /// Creates an error with an unprefixed message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Creates an error prefixed with the offending field path.
    #[must_use]
    pub fn field(path: &str, message: impl AsRef<str>) -> Self {
        Self {
            message: format!("{path}: {}", message.as_ref()),
        }
    }
}

/// Converts an exact integer-valued floating-point JSON number to an integer representation.
///
/// `serde_json` preserves `.0` on floats, whereas Go decoders such as sing-box reject fractional
/// syntax on integer fields like `server_port`.
#[must_use]
pub fn normalize_number(number: &Number) -> Number {
    if number.is_u64() || number.is_i64() {
        return number.clone();
    }
    let Some(float) = number.as_f64() else {
        return number.clone();
    };
    if !float.is_finite() || float.fract() != 0.0 {
        return number.clone();
    }
    if float == 0.0 {
        return Number::from(0_u64);
    }
    let text = format!("{float:.0}");
    if let Ok(uint) = text.parse::<u64>() {
        return Number::from(uint);
    }
    if let Ok(int) = text.parse::<i64>() {
        return Number::from(int);
    }
    number.clone()
}

/// Extracts an exact `i64` from a JSON number, including integer-valued floats.
#[must_use]
pub fn parse_i64_exact(value: &Value) -> Option<i64> {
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
    format!("{float:.0}").parse::<i64>().ok()
}

/// Extracts an exact `u64` from a JSON number, including integer-valued non-negative floats.
#[must_use]
pub fn parse_u64_exact(value: &Value) -> Option<u64> {
    if let Some(uint) = value.as_u64() {
        return Some(uint);
    }
    if let Some(int) = value.as_i64() {
        return u64::try_from(int).ok();
    }
    let float = value.as_f64()?;
    if !float.is_finite() || float < 0.0 || float.fract() != 0.0 {
        return None;
    }
    format!("{float:.0}").parse::<u64>().ok()
}

/// Parses an exact `u32` from a JSON number.
///
/// # Errors
///
/// Returns [`FieldError`] when `value` is not an exact integer in `0..=u32::MAX`.
pub fn parse_u32_exact(value: &Value, path: &str) -> Result<u32, FieldError> {
    parse_u64_exact(value)
        .and_then(|num| u32::try_from(num).ok())
        .ok_or_else(|| FieldError::field(path, "expected u32 integer"))
}

/// Reads an optional JSON number field, treating `null` as absent and normalizing exact floats.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is present, non-null, and not a number.
pub fn optional_number(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<Value>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    value
        .as_number()
        .map(|num| Some(Value::Number(normalize_number(num))))
        .ok_or_else(|| FieldError::field(path, "expected number"))
}

/// Reads an optional TCP/UDP port number (`1..=65535`), treating `null` as absent.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is not an exact integer in `1..=65535`.
pub fn optional_u16_port(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<u16>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let port = parse_u64_exact(value)
        .and_then(|num| u16::try_from(num).ok())
        .filter(|&port| port >= 1)
        .ok_or_else(|| FieldError::field(path, "expected port in 1..=65535"))?;
    Ok(Some(port))
}

/// Reads a required TCP/UDP port number (`1..=65535`).
///
/// # Errors
///
/// Returns [`FieldError`] when the field is missing or not an exact integer in `1..=65535`.
pub fn required_u16_port(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<u16, FieldError> {
    optional_u16_port(map, key, path)?
        .ok_or_else(|| FieldError::field(path, "missing required port"))
}

/// Reads an optional exact `u32` field, treating `null` as absent.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is present, non-null, and not an exact `u32`.
pub fn optional_u32(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<u32>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    parse_u32_exact(value, path).map(Some)
}

/// Reads an optional exact `u64` field, treating `null` as absent.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is present, non-null, and not an exact `u64`.
pub fn optional_u64(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<u64>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    parse_u64_exact(value)
        .map(Some)
        .ok_or_else(|| FieldError::field(path, "expected u64 integer"))
}

/// Reads an optional exact `i32` field, treating `null` as absent.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is present, non-null, and not an exact `i32`.
pub fn optional_i32(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<i32>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    parse_i64_exact(value)
        .and_then(|num| i32::try_from(num).ok())
        .map(Some)
        .ok_or_else(|| FieldError::field(path, "expected i32 integer"))
}

/// Reads an optional exact `i64` field, treating `null` as absent.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is present, non-null, and not an exact `i64`.
pub fn optional_i64(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<i64>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    parse_i64_exact(value)
        .map(Some)
        .ok_or_else(|| FieldError::field(path, "expected i64 integer"))
}

/// Reads an optional string field, treating `null` as absent.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is present, non-null, and not a string.
pub fn optional_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<&'a str>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    value
        .as_str()
        .map(Some)
        .ok_or_else(|| FieldError::field(path, "expected string"))
}

/// Reads a required string field.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is missing or not a string.
pub fn required_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<&'a str, FieldError> {
    optional_str(map, key, path)?.ok_or_else(|| FieldError::field(path, "missing required string"))
}

/// Reads an optional boolean field, treating `null` as absent.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is present, non-null, and not a boolean.
pub fn optional_bool(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<bool>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    value
        .as_bool()
        .map(Some)
        .ok_or_else(|| FieldError::field(path, "expected boolean"))
}

/// Reads a required boolean field.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is missing or not a boolean.
pub fn required_bool(map: &Map<String, Value>, key: &str, path: &str) -> Result<bool, FieldError> {
    optional_bool(map, key, path)?
        .ok_or_else(|| FieldError::field(path, "missing required boolean"))
}

/// Reads an optional object field, treating `null` as absent.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is present, non-null, and not an object.
pub fn optional_object<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<&'a Map<String, Value>>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    value
        .as_object()
        .map(Some)
        .ok_or_else(|| FieldError::field(path, "expected object"))
}

/// Reads an optional array-of-strings field, treating `null` as absent.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is present, non-null, and not an array of strings.
pub fn optional_string_array(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<Vec<String>>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let arr = value
        .as_array()
        .ok_or_else(|| FieldError::field(path, "expected array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item
            .as_str()
            .ok_or_else(|| FieldError::field(&format!("{path}.{idx}"), "expected string"))?;
        out.push(s.to_owned());
    }
    Ok(Some(out))
}

/// Reads an optional string-to-string JSON map field.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is not an object or contains a non-string value.
pub fn optional_string_map(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<Map<String, Value>>, FieldError> {
    let Some(obj) = optional_object(map, key, path)? else {
        return Ok(None);
    };
    let mut out = Map::with_capacity(obj.len());
    for (k, v) in obj {
        let s = v
            .as_str()
            .ok_or_else(|| FieldError::field(&format!("{path}.{k}"), "expected string"))?;
        out.insert(k.clone(), Value::String(s.to_owned()));
    }
    Ok(Some(out))
}

/// Reads an optional string-to-string map into a deterministic [`BTreeMap`].
///
/// # Errors
///
/// Returns [`FieldError`] when the field is not an object or contains a non-string value.
pub fn optional_string_btree_map(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<BTreeMap<String, String>>, FieldError> {
    let Some(obj) = optional_object(map, key, path)? else {
        return Ok(None);
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = v
            .as_str()
            .ok_or_else(|| FieldError::field(&format!("{path}.{k}"), "expected string"))?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(Some(out))
}

/// Reads an optional string-to-string-list map (such as HTTP/1.1 headers) into a [`BTreeMap`].
///
/// # Errors
///
/// Returns [`FieldError`] when the field is not an object or any value is not a string array.
pub fn optional_string_vec_map(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<BTreeMap<String, Vec<String>>>, FieldError> {
    let Some(obj) = optional_object(map, key, path)? else {
        return Ok(None);
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let arr = v
            .as_array()
            .ok_or_else(|| FieldError::field(&format!("{path}.{k}"), "expected array"))?;
        let mut values = Vec::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let s = item.as_str().ok_or_else(|| {
                FieldError::field(&format!("{path}.{k}.{idx}"), "expected string")
            })?;
            values.push(s.to_owned());
        }
        out.insert(k.clone(), values);
    }
    Ok(Some(out))
}

/// Inserts a key into `out` when `value` is `Some`.
pub fn insert_if_some(out: &mut Map<String, Value>, key: &str, value: Option<Value>) {
    if let Some(val) = value {
        out.insert(key.to_owned(), val);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn validates_ports_and_exact_u32() {
        let obj = json!({
            "ok_port": 443,
            "float_port": 8443.0,
            "zero_port": 0,
            "high_port": 70_000,
            "frac_port": 443.5,
            "u32_ok": 42,
            "u32_neg": -1,
        });
        let map = obj.as_object().unwrap();

        assert_eq!(
            optional_u16_port(map, "ok_port", "port").unwrap(),
            Some(443)
        );
        assert_eq!(
            optional_u16_port(map, "float_port", "port").unwrap(),
            Some(8443)
        );
        optional_u16_port(map, "zero_port", "port").unwrap_err();
        optional_u16_port(map, "high_port", "port").unwrap_err();
        optional_u16_port(map, "frac_port", "port").unwrap_err();
        assert_eq!(optional_u32(map, "u32_ok", "u32").unwrap(), Some(42));
        optional_u32(map, "u32_neg", "u32").unwrap_err();
    }
}
