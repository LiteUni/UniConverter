//! Dialect codec contracts and module dispatch.

pub mod clash;
pub mod hiddify;
pub mod singbox;
pub mod singbox_common;
pub mod uri;
pub mod v2fly;
pub mod xray;

use thiserror::Error;

use crate::detect::{DetectError, Format};
use crate::ir::IrDocument;
use crate::wire::{Base64Error, FieldError, YamlError};

/// Result of parsing a dialect configuration into canonical IR.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParseOutput {
    /// Parsed canonical proxy document.
    pub document: IrDocument,
    /// Non-fatal warnings encountered while parsing or skipping unsupported items.
    pub warnings: Vec<String>,
}

/// Options controlling dialect emission.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmitOptions {
    /// Optional DNS resolver tag attached to outbounds/endpoints declaring `ip_version`.
    pub domain_resolver_tag: Option<String>,
    /// Emit Clash output as pretty-printed JSON instead of YAML.
    pub clash_json: bool,
    /// Encode URI list output as standard Base64.
    pub uri_base64: bool,
}

/// Result of emitting a canonical IR document in a target dialect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmitOutput {
    /// Rendered target configuration text.
    pub content: String,
    /// Non-fatal warnings describing dropped or downgraded fields.
    pub warnings: Vec<String>,
}

/// Error returned while detecting, parsing, or emitting proxy configurations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TranspileError {
    /// Automatic or explicit format detection failed.
    #[error(transparent)]
    Detect(#[from] DetectError),
    /// YAML or JSON document parsing failed.
    #[error(transparent)]
    Yaml(#[from] YamlError),
    /// A wire-format field failed type or range validation.
    #[error(transparent)]
    Field(#[from] FieldError),
    /// Bounded Base64 decoding failed.
    #[error(transparent)]
    Base64(#[from] Base64Error),
    /// Selected dialect codec has not been implemented yet.
    #[error("{format} codec is not yet implemented")]
    NotImplemented {
        /// Unimplemented dialect.
        format: Format,
    },
    /// Domain-level validation or emission error.
    #[error("{message}")]
    Invalid {
        /// Error description.
        message: String,
    },
}

impl TranspileError {
    /// Constructs a domain-level [`TranspileError::Invalid`] error.
    #[must_use]
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid {
            message: message.into(),
        }
    }
}

/// Validates that TLS options satisfy Cronet/NaiveProxy constraints.
///
/// Returns `Some((field_path, reason))` for the first unsupported constraint.
pub(crate) const fn check_naive_tls_constraints(
    tls: &crate::ir::TlsOptions,
    allow_disabled: bool,
) -> Option<(&'static str, &'static str)> {
    if !allow_disabled && !tls.enabled {
        return Some(("tls", "naive requires tls.enabled: true"));
    }
    if tls.insecure {
        return Some(("tls.insecure", "naive does not support tls.insecure"));
    }
    if tls.reality.is_some() {
        return Some(("tls.reality", "naive does not support REALITY"));
    }
    if !tls.alpn.is_empty() {
        return Some(("tls.alpn", "naive does not support custom ALPN"));
    }
    if tls.utls_fingerprint.is_some() {
        return Some(("tls.utls", "naive does not support uTLS fingerprints"));
    }
    if !tls.pinned_cert_sha256.is_empty() {
        return Some((
            "tls.certificate_sha256",
            "naive does not support pinned certificate digests",
        ));
    }
    if tls.client_identity.is_some() {
        return Some((
            "tls.client_certificate",
            "naive does not support mutual TLS client identity",
        ));
    }
    None
}

fn validate_naive_header_name(key: &str) -> Result<(), &'static str> {
    if key.is_empty() {
        return Err("header name must not be empty");
    }
    if key
        .bytes()
        .any(|b| !b.is_ascii() || b.is_ascii_control() || b.is_ascii_whitespace() || b == b':')
    {
        return Err("header name contains forbidden character");
    }
    Ok(())
}

fn validate_naive_header_value(value: &str) -> Result<(), &'static str> {
    if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err("header value contains forbidden control character");
    }
    Ok(())
}

/// Validates a NaiveProxy HTTP header name/value pair against CRLF, NUL, and malformed keys.
pub(crate) fn validate_naive_header(key: &str, value: &str) -> Result<(), &'static str> {
    validate_naive_header_name(key)?;
    validate_naive_header_value(value)
}

/// Parses CRLF/LF-delimited NaiveProxy `extra-headers` lines (`Key: Value`), rejecting injection.
pub(crate) fn parse_naive_header_lines(raw: &str) -> Result<Vec<(String, String)>, &'static str> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let body = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw);
    let mut headers = Vec::new();
    let mut parts = body.split('\n').peekable();
    while let Some(segment) = parts.next() {
        let line = if parts.peek().is_some() {
            segment.strip_suffix('\r').unwrap_or(segment)
        } else {
            segment
        };
        if line.is_empty() {
            return Err("extra-headers contains an empty line");
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err("extra-headers line is missing ':' separator");
        };
        let trimmed_value = value.trim_matches([' ', '\t']);
        validate_naive_header(key, trimmed_value)?;
        headers.push((key.to_owned(), trimmed_value.to_owned()));
    }
    Ok(headers)
}

/// Formats NaiveProxy `extra-headers` as a CRLF-delimited `Key: Value` string after validation.
pub(crate) fn format_naive_headers_crlf(
    headers: &[(String, String)],
) -> Result<String, &'static str> {
    let mut out = String::new();
    for (idx, (key, value)) in headers.iter().enumerate() {
        validate_naive_header(key, value)?;
        if idx > 0 {
            out.push_str("\r\n");
        }
        out.push_str(key);
        out.push_str(": ");
        out.push_str(value);
    }
    Ok(out)
}

/// Parses a JSON/YAML mapping of `{ key: string | [string] }` into validated NaiveProxy headers.
pub(crate) fn parse_naive_header_map(
    map: &serde_json::Map<String, serde_json::Value>,
    path: &str,
) -> Result<Vec<(String, String)>, FieldError> {
    let mut headers = Vec::new();
    for (key, value) in map {
        validate_naive_header_name(key)
            .map_err(|msg| FieldError::field(&format!("{path}.{key}"), msg))?;
        match value {
            serde_json::Value::String(s) => {
                validate_naive_header_value(s)
                    .map_err(|msg| FieldError::field(&format!("{path}.{key}"), msg))?;
                headers.push((key.clone(), s.clone()));
            }
            serde_json::Value::Array(items) => {
                headers.reserve(items.len());
                for (idx, item) in items.iter().enumerate() {
                    let s = item.as_str().ok_or_else(|| {
                        FieldError::field(&format!("{path}.{key}.{idx}"), "expected string")
                    })?;
                    validate_naive_header_value(s)
                        .map_err(|msg| FieldError::field(&format!("{path}.{key}.{idx}"), msg))?;
                    headers.push((key.clone(), s.to_owned()));
                }
            }
            _ => {
                return Err(FieldError::field(
                    &format!("{path}.{key}"),
                    "expected string or array of strings",
                ));
            }
        }
    }
    Ok(headers)
}
