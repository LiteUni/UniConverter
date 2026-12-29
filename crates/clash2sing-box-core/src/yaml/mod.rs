//! YAML and JSON document parsing with Clash-schema string preservation.

mod json;
mod node;
mod scalar;

use serde_json::Value;
use thiserror::Error;

use crate::protocols;
use crate::yaml::json::JsonParseError;

/// Maximum container nesting and alias-expansion depth accepted in one document.
pub(crate) const MAX_NESTING_DEPTH: usize = 64;

/// Maximum combined parsed-node and alias-expansion budget per document.
pub(crate) const MAX_NODES: usize = 200_000;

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
    node::parse_yaml_document(content, protocols::clash_proxy_shape)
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
