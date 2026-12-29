//! Extended and Hiddify protocol converters.

mod helpers;
mod masque;
mod mieru;
mod shadowquic;
mod sudoku;
mod trusttunnel;
mod vless;
mod vmess;
mod wireguard;

use serde_json::{Map, Value};

use crate::envelope::ConvertedProxy;
use crate::options::SingboxVariant;
use crate::protocols::ProtocolError;
use crate::schema_shape::FieldShape;

/// Returns `true` when `proxy_type` is handled by this module.
#[must_use]
pub fn supports_type(proxy_type: &str) -> bool {
    matches!(
        proxy_type,
        "vmess"
            | "vless"
            | "wireguard"
            | "mieru"
            | "sudoku"
            | "shadowquic"
            | "trusttunnel"
            | "masque"
    )
}

/// Attempts to convert an extended Clash proxy, returning `Ok(None)` when handled elsewhere.
///
/// # Errors
///
/// Returns [`ProtocolError`] when a recognized proxy is malformed or uses unsupported options.
pub fn convert(
    proxy: &Map<String, Value>,
    variant: SingboxVariant,
) -> Result<Option<ConvertedProxy>, ProtocolError> {
    let Some(proxy_type) = proxy.get("type").and_then(Value::as_str) else {
        return Ok(None);
    };

    let result = match proxy_type {
        "vmess" => vmess::convert(proxy, variant)?,
        "vless" => vless::convert(proxy, variant)?,
        "wireguard" => wireguard::convert(proxy, variant)?,
        "mieru" => require_hiddify(proxy_type, variant, || mieru::convert(proxy))?,
        "sudoku" => require_hiddify(proxy_type, variant, || sudoku::convert(proxy))?,
        "shadowquic" => require_hiddify(proxy_type, variant, || shadowquic::convert(proxy))?,
        "trusttunnel" => require_hiddify(proxy_type, variant, || trusttunnel::convert(proxy))?,
        "masque" => require_hiddify(proxy_type, variant, || masque::convert(proxy))?,
        _ => return Ok(None),
    };
    Ok(Some(result))
}

fn require_hiddify(
    proxy_type: &str,
    variant: SingboxVariant,
    converter: impl FnOnce() -> Result<ConvertedProxy, ProtocolError>,
) -> Result<ConvertedProxy, ProtocolError> {
    if variant == SingboxVariant::Upstream {
        return Err(ProtocolError::new(format!(
            "unsupported proxy type \"{proxy_type}\""
        )));
    }
    converter()
}

/// Returns the string-preservation field shape for an extended Clash proxy type.
#[must_use]
pub fn field_shape(proxy_type: &str) -> Option<&'static FieldShape> {
    match proxy_type {
        "vmess" => Some(&vmess::FIELD_SHAPE),
        "vless" => Some(&vless::FIELD_SHAPE),
        "wireguard" => Some(&wireguard::FIELD_SHAPE),
        "mieru" => Some(&mieru::FIELD_SHAPE),
        "sudoku" => Some(&sudoku::FIELD_SHAPE),
        "shadowquic" => Some(&shadowquic::FIELD_SHAPE),
        "trusttunnel" => Some(&trusttunnel::FIELD_SHAPE),
        "masque" => Some(&masque::FIELD_SHAPE),
        _ => None,
    }
}
