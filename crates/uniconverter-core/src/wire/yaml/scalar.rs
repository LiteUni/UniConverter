//! YAML 1.2 Core Schema scalar resolution matching Go `yaml.v3` string preservation rules.

use saphyr_parser::Tag;
use serde_json::{Number, Value};

use crate::wire::helpers;
use crate::wire::yaml::YamlError;

/// Maximum integer magnitude representable without precision loss in IEEE 754 `f64` (`2^53 - 1`).
const MAX_SAFE_INT: i128 = (1_i128 << 53) - 1;

/// Scalar quoting or block style carried over from the YAML event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawScalarStyle {
    /// Unquoted plain scalar eligible for implicit Core Schema typing.
    Plain,
    /// Quoted or block scalar always treated as text unless explicitly tagged.
    Text,
}

/// Compact explicit YAML tag representation avoiding per-node heap clones of tag prefixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoreTag {
    /// `!!str`.
    Str,
    /// `!!null`.
    Null,
    /// `!!bool`.
    Bool,
    /// `!!int`.
    Int,
    /// `!!float`.
    Float,
    /// `!!merge`.
    Merge,
    /// Any non-core or unrecognized explicit tag.
    Other,
}

impl CoreTag {
    pub(crate) fn from_saphyr(tag: &Tag) -> Self {
        if !(tag.is_yaml_core_schema() || tag.handle == "!!") {
            return Self::Other;
        }
        match tag.suffix.as_str() {
            "str" => Self::Str,
            "null" => Self::Null,
            "bool" => Self::Bool,
            "int" => Self::Int,
            "float" => Self::Float,
            "merge" => Self::Merge,
            _ => Self::Other,
        }
    }
}

/// Resolves a YAML scalar into a JSON value according to its style, tag, and string expectation.
pub(crate) fn resolve_scalar(
    raw: &str,
    style: RawScalarStyle,
    tag: Option<CoreTag>,
    preserve_string: bool,
) -> Result<Value, YamlError> {
    if let Some(tag) = tag {
        return resolve_tagged_scalar(raw, tag);
    }

    if style != RawScalarStyle::Plain {
        return Ok(Value::String(raw.to_owned()));
    }

    if is_null_literal(raw) {
        return Ok(Value::Null);
    }

    // Preserve unquoted non-null scalars in string-accepting Clash proxy fields.
    if preserve_string {
        return Ok(Value::String(raw.to_owned()));
    }

    if let Some(boolean) = parse_bool(raw) {
        return Ok(Value::Bool(boolean));
    }

    if is_int_literal(raw) {
        return Ok(parse_safe_int(raw).map_or_else(|| Value::String(raw.to_owned()), Value::Number));
    }

    if is_non_finite_float_literal(raw) {
        // `serde_json::Value` cannot represent infinities or NaN; preserve the literal as text.
        return Ok(Value::String(raw.to_owned()));
    }

    if is_float_literal(raw) {
        return Ok(
            parse_finite_float(raw).map_or_else(|| Value::String(raw.to_owned()), Value::Number)
        );
    }

    Ok(Value::String(raw.to_owned()))
}

fn resolve_tagged_scalar(raw: &str, tag: CoreTag) -> Result<Value, YamlError> {
    match tag {
        CoreTag::Null if is_null_literal(raw) => Ok(Value::Null),
        CoreTag::Null => Err(YamlError::new("invalid !!null scalar")),
        CoreTag::Bool => parse_bool(raw)
            .map(Value::Bool)
            .ok_or_else(|| YamlError::new("invalid !!bool scalar")),
        CoreTag::Int => {
            if !is_int_literal(raw) {
                return Err(YamlError::new("invalid !!int scalar"));
            }
            Ok(parse_safe_int(raw).map_or_else(|| Value::String(raw.to_owned()), Value::Number))
        }
        CoreTag::Float => {
            if is_non_finite_float_literal(raw) {
                return Ok(Value::String(raw.to_owned()));
            }
            if !is_float_literal(raw) && !is_decimal_int_literal(raw) {
                return Err(YamlError::new("invalid !!float scalar"));
            }
            Ok(
                parse_finite_float(raw)
                    .map_or_else(|| Value::String(raw.to_owned()), Value::Number),
            )
        }
        // `!!str`, `!!merge`, and non-core tags preserve the scalar text verbatim.
        CoreTag::Str | CoreTag::Merge | CoreTag::Other => Ok(Value::String(raw.to_owned())),
    }
}

fn is_null_literal(raw: &str) -> bool {
    matches!(raw, "" | "~" | "null" | "Null" | "NULL")
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw {
        "true" | "True" | "TRUE" => Some(true),
        "false" | "False" | "FALSE" => Some(false),
        _ => None,
    }
}

fn is_int_literal(raw: &str) -> bool {
    is_decimal_int_literal(raw) || is_octal_int_literal(raw) || is_hex_int_literal(raw)
}

fn is_decimal_int_literal(raw: &str) -> bool {
    let digits = raw.strip_prefix(['+', '-']).unwrap_or(raw);
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_octal_int_literal(raw: &str) -> bool {
    raw.strip_prefix("0o").is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|b| matches!(b, b'0'..=b'7'))
    })
}

fn is_hex_int_literal(raw: &str) -> bool {
    raw.strip_prefix("0x")
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn parse_safe_int(raw: &str) -> Option<Number> {
    let parsed = if let Some(digits) = raw.strip_prefix("0o") {
        i128::from_str_radix(digits, 8).ok()?
    } else if let Some(digits) = raw.strip_prefix("0x") {
        i128::from_str_radix(digits, 16).ok()?
    } else {
        raw.parse::<i128>().ok()?
    };

    if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&parsed) {
        return None;
    }
    i64::try_from(parsed).ok().map(Number::from)
}

fn is_non_finite_float_literal(raw: &str) -> bool {
    let body = raw.strip_prefix(['+', '-']).unwrap_or(raw);
    if matches!(body, ".inf" | ".Inf" | ".INF") {
        return true;
    }
    matches!(raw, ".nan" | ".NaN" | ".NAN")
}

fn is_float_literal(raw: &str) -> bool {
    let body = raw.strip_prefix(['+', '-']).unwrap_or(raw);
    let (mantissa, exponent) = body
        .find(['e', 'E'])
        .map_or((body, None), |idx| (&body[..idx], Some(&body[idx + 1..])));

    let has_dot = mantissa.contains('.');
    if !has_dot && exponent.is_none() {
        return false;
    }

    let mantissa_ok = if let Some((whole, frac)) = mantissa.split_once('.') {
        !frac.contains('.')
            && (!whole.is_empty() || !frac.is_empty())
            && whole.bytes().all(|b| b.is_ascii_digit())
            && frac.bytes().all(|b| b.is_ascii_digit())
    } else {
        !mantissa.is_empty() && mantissa.bytes().all(|b| b.is_ascii_digit())
    };
    if !mantissa_ok {
        return false;
    }

    exponent.is_none_or(|exp| {
        let digits = exp.strip_prefix(['+', '-']).unwrap_or(exp);
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    })
}

fn parse_finite_float(raw: &str) -> Option<Number> {
    let parsed = raw.parse::<f64>().ok()?;
    if !parsed.is_finite() {
        return None;
    }
    let number = Number::from_f64(parsed)?;
    Some(helpers::normalize_number(&number))
}
