//! Standard Clash protocol converters and YAML string-preservation shapes.

mod basic;
mod endpoints;
mod shadowsocks;
mod shapes;
mod snell;
mod tls_stream;
mod validation;

use serde_json::{Map, Value};

use crate::envelope::ConvertedProxy;
use crate::options::SingboxVariant;
use crate::protocols::ProtocolError;
use crate::schema_shape::FieldShape;

/// The only VLESS flow implemented by sing-box.
pub const VLESS_FLOW: &str = "xtls-rprx-vision";

/// Returns `true` when `proxy_type` is handled by this module.
#[must_use]
pub fn supports_type(proxy_type: &str) -> bool {
    matches!(
        proxy_type,
        "anytls"
            | "direct"
            | "reject"
            | "http"
            | "hysteria"
            | "hysteria2"
            | "ss"
            | "snell"
            | "socks5"
            | "ssh"
            | "trojan"
            | "tuic"
            | "tailscale"
            | "openvpn"
    )
}

/// Attempts to convert a standard Clash proxy, returning `Ok(None)` when handled elsewhere.
///
/// # Errors
///
/// Returns [`ProtocolError`] when a recognized proxy is malformed or uses unsupported options.
pub fn convert(
    proxy: &Map<String, Value>,
    _variant: SingboxVariant,
) -> Result<Option<ConvertedProxy>, ProtocolError> {
    let Some(proxy_type) = proxy.get("type").and_then(Value::as_str) else {
        return Ok(None);
    };

    let converted = match proxy_type {
        "anytls" => basic::convert_anytls(proxy)?,
        "direct" => basic::convert_direct(proxy)?,
        "reject" => basic::convert_reject(proxy)?,
        "http" => basic::convert_http(proxy)?,
        "socks5" => basic::convert_socks5(proxy)?,
        "ssh" => basic::convert_ssh(proxy)?,
        "hysteria" => tls_stream::convert_hysteria(proxy)?,
        "hysteria2" => tls_stream::convert_hysteria2(proxy)?,
        "trojan" => tls_stream::convert_trojan(proxy)?,
        "tuic" => tls_stream::convert_tuic(proxy)?,
        "ss" => shadowsocks::convert_shadowsocks(proxy)?,
        "snell" => snell::convert_snell(proxy)?,
        "tailscale" => endpoints::convert_tailscale(proxy)?,
        "openvpn" => endpoints::convert_openvpn(proxy)?,
        _ => return Ok(None),
    };

    Ok(Some(converted))
}

/// Returns the string-preservation field shape for a standard Clash proxy type.
#[must_use]
pub fn field_shape(proxy_type: &str) -> Option<&'static FieldShape> {
    shapes::field_shape(proxy_type)
}
