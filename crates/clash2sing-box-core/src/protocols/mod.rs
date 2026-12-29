//! Protocol converter dispatch spanning standard and extended protocol modules.

pub mod ext_protocols;
pub mod std_protocols;

use serde_json::{Map, Value};
use thiserror::Error;

use crate::common::CommonError;
use crate::envelope::ConvertedProxy;
use crate::options::SingboxVariant;
use crate::schema_shape::{CLASH_PROXY_RAW_SHAPE, FieldShape};

/// Error raised when a Clash proxy cannot be converted into sing-box form.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct ProtocolError {
    /// Field-qualified or protocol-level failure reason.
    pub message: String,
}

impl ProtocolError {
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

impl From<CommonError> for ProtocolError {
    fn from(value: CommonError) -> Self {
        Self {
            message: value.message,
        }
    }
}

/// Converts a single Clash proxy map into a [`ConvertedProxy`] for `variant`.
///
/// # Errors
///
/// Returns [`ProtocolError`] when `type` is missing/unsupported, an option is unsupported for
/// `variant`, or a proxy field is malformed.
pub fn convert_proxy(
    proxy: &Map<String, Value>,
    variant: SingboxVariant,
) -> Result<ConvertedProxy, ProtocolError> {
    if let Some(converted) = std_protocols::convert(proxy, variant)? {
        return Ok(converted);
    }
    if let Some(converted) = ext_protocols::convert(proxy, variant)? {
        return Ok(converted);
    }
    let proxy_type = proxy
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("<missing>");
    Err(ProtocolError::new(format!(
        "unsupported proxy type \"{proxy_type}\""
    )))
}

/// Returns the string-preservation field shape for `proxy_type`, falling back to raw proxy fields.
#[must_use]
pub fn clash_proxy_shape(proxy_type: Option<&str>) -> &'static FieldShape {
    let Some(name) = proxy_type else {
        return &CLASH_PROXY_RAW_SHAPE;
    };
    std_protocols::field_shape(name)
        .or_else(|| ext_protocols::field_shape(name))
        .unwrap_or(&CLASH_PROXY_RAW_SHAPE)
}
