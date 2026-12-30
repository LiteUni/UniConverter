//! DoS-bounded YAML and JSON document parsing with schema-driven string preservation.

mod node;
mod scalar;

use serde_json::Value;
use thiserror::Error;

use crate::wire::json::{self, JsonParseError};
use crate::wire::schema_shape::{self, FieldShape};

/// Maximum container nesting and alias-expansion depth accepted in one document.
pub const MAX_NESTING_DEPTH: usize = 64;

/// Maximum combined parsed-node and alias-expansion budget per document.
pub const MAX_NODES: usize = 200_000;

/// Maximum cumulative expanded scalar bytes allowed per YAML document (32 MiB).
pub const MAX_EXPANDED_BYTES: usize = 32 * 1024 * 1024;

/// Error returned when parsing a YAML or JSON configuration document fails.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct YamlError {
    /// Parser error description.
    pub message: String,
}

impl YamlError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Parses a Clash YAML document into a JSON value while preserving schema-string scalars.
///
/// # Errors
///
/// Returns [`YamlError`] when YAML syntax is invalid, anchor/alias limits or cycles are
/// violated, or an explicit YAML core tag carries an invalid scalar.
pub fn parse_yaml(content: &str) -> Result<Value, YamlError> {
    node::parse_yaml_document(content, schema_shape::clash_proxy_shape)
}

/// Parses a YAML document using a caller-supplied proxy-type [`FieldShape`] resolver.
///
/// # Errors
///
/// Returns [`YamlError`] when YAML syntax is invalid or resource limits are exceeded.
pub fn parse_yaml_with_shape(
    content: &str,
    shape_for_type: impl Fn(Option<&str>) -> &'static FieldShape,
) -> Result<Value, YamlError> {
    node::parse_yaml_document(content, shape_for_type)
}

/// Parses a configuration document as JSON first, falling back to YAML, requiring an object root.
///
/// JSON is attempted first because tab-indented JSON is valid JSON but invalid YAML.
///
/// # Errors
///
/// Returns [`YamlError`] when neither JSON nor YAML parsing succeeds, when resource limits are
/// exceeded, or when the parsed value is not a JSON object.
pub fn parse_document(content: &str, source: &str) -> Result<Value, YamlError> {
    let parsed = match json::parse_json_bounded(content, MAX_NODES, MAX_NESTING_DEPTH) {
        Ok(value) => value,
        Err(JsonParseError::LimitExceeded(err)) => {
            return Err(YamlError::new(format!(
                "Could not parse {source} as JSON or YAML: {err}"
            )));
        }
        Err(JsonParseError::Syntax) => parse_yaml(content).map_err(|err| {
            YamlError::new(format!("Could not parse {source} as JSON or YAML: {err}"))
        })?,
    };

    if !parsed.is_object() {
        return Err(YamlError::new(format!(
            "{source} does not contain a configuration object"
        )));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn preserves_clash_schema_string_scalars() {
        let yaml = "proxies:\n  - name: 0123\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    password: 123456\n    cipher: aes-128-gcm\n";
        let value = parse_yaml(yaml).unwrap();
        assert_eq!(
            value,
            json!({
                "proxies": [{
                    "name": "0123",
                    "type": "ss",
                    "server": "1.2.3.4",
                    "port": 443,
                    "password": "123456",
                    "cipher": "aes-128-gcm",
                }]
            })
        );
    }

    #[test]
    fn rejects_cyclic_aliases_and_excessive_nesting() {
        let cyclic = "a: &loop\n  b: *loop\n";
        assert!(
            parse_yaml(cyclic)
                .unwrap_err()
                .to_string()
                .contains("cyclic")
        );

        let deep = format!(
            "{}{}",
            "[".repeat(MAX_NESTING_DEPTH + 5),
            "]".repeat(MAX_NESTING_DEPTH + 5)
        );
        parse_document(&deep, "deep.json").unwrap_err();
    }
}
