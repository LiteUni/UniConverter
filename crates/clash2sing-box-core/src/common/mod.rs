//! Shared dial, multiplex, TLS, and transport conversion helpers.

pub mod dial;
pub mod multiplex;
pub mod tls;
pub mod transport;

use serde_json::{Map, Number, Value};
use thiserror::Error;

/// Converts an exact integer-valued floating-point JSON number to an integer representation.
///
/// JavaScript serializes `443.0` as `443`, while `serde_json` preserves `.0` on floats and
/// sing-box's Go decoder rejects fractional syntax on integer fields such as `server_port`.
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

/// Reads an optional JSON number field from a JSON object, treating `null` as absent and
/// normalizing integer-valued floats.
///
/// # Errors
///
/// Returns [`CommonError`] when the field is present, non-null, and not a number.
pub fn optional_number(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<Value>, CommonError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    value
        .as_number()
        .map(|num| Some(Value::Number(normalize_number(num))))
        .ok_or_else(|| CommonError::field(path, "expected number"))
}

/// Error raised when a shared Clash proxy field has an invalid type or value.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct CommonError {
    /// Field-qualified error message matching the conversion warning format.
    pub message: String,
}

impl CommonError {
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

/// Reads an optional string field from a JSON object, treating `null` as absent.
///
/// # Errors
///
/// Returns [`CommonError`] when the field is present, non-null, and not a string.
pub fn optional_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<&'a str>, CommonError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    value
        .as_str()
        .map(Some)
        .ok_or_else(|| CommonError::field(path, "expected string"))
}

/// Reads a required string field from a JSON object.
///
/// # Errors
///
/// Returns [`CommonError`] when the field is missing or not a string.
pub fn required_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<&'a str, CommonError> {
    optional_str(map, key, path)?.ok_or_else(|| CommonError::field(path, "missing required string"))
}

/// Reads an optional boolean field from a JSON object, treating `null` as absent.
///
/// # Errors
///
/// Returns [`CommonError`] when the field is present, non-null, and not a boolean.
pub fn optional_bool(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<bool>, CommonError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    value
        .as_bool()
        .map(Some)
        .ok_or_else(|| CommonError::field(path, "expected boolean"))
}

/// Reads a required boolean field from a JSON object.
///
/// # Errors
///
/// Returns [`CommonError`] when the field is missing or not a boolean.
pub fn required_bool(map: &Map<String, Value>, key: &str, path: &str) -> Result<bool, CommonError> {
    optional_bool(map, key, path)?
        .ok_or_else(|| CommonError::field(path, "missing required boolean"))
}

/// Reads an optional object field from a JSON object, treating `null` as absent.
///
/// # Errors
///
/// Returns [`CommonError`] when the field is present, non-null, and not an object.
pub fn optional_object<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<&'a Map<String, Value>>, CommonError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    value
        .as_object()
        .map(Some)
        .ok_or_else(|| CommonError::field(path, "expected object"))
}

/// Reads an optional array-of-strings field from a JSON object, treating `null` as absent.
///
/// # Errors
///
/// Returns [`CommonError`] when the field is present, non-null, and not an array of strings.
pub fn optional_string_array(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<Vec<String>>, CommonError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let arr = value
        .as_array()
        .ok_or_else(|| CommonError::field(path, "expected array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item
            .as_str()
            .ok_or_else(|| CommonError::field(&format!("{path}.{idx}"), "expected string"))?;
        out.push(s.to_owned());
    }
    Ok(Some(out))
}

/// Reads an optional string-to-string map field from a JSON object.
///
/// # Errors
///
/// Returns [`CommonError`] when the field is not an object or contains a non-string value.
pub fn optional_string_map(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<Map<String, Value>>, CommonError> {
    let Some(obj) = optional_object(map, key, path)? else {
        return Ok(None);
    };
    let mut out = Map::with_capacity(obj.len());
    for (k, v) in obj {
        let s = v
            .as_str()
            .ok_or_else(|| CommonError::field(&format!("{path}.{k}"), "expected string"))?;
        out.insert(k.clone(), Value::String(s.to_owned()));
    }
    Ok(Some(out))
}

/// Inserts a key into `out` when `value` is `Some`.
pub fn insert_if_some(out: &mut Map<String, Value>, key: &str, value: Option<Value>) {
    if let Some(val) = value {
        out.insert(key.to_owned(), val);
    }
}
