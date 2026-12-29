//! Hiddify ShadowQUIC protocol converter.

use serde_json::{Map, Value};

use super::helpers::{
    insert_str, insert_string_array, insert_true, required_min_len_str, required_number,
    validate_dial_fields,
};
use crate::common::dial::{insert_dial_fields, insert_network_field};
use crate::common::{optional_bool, optional_str, optional_string_array, required_str};
use crate::envelope::{ConvertedProxy, as_outbound};
use crate::protocols::ProtocolError;
use crate::schema_shape::{CLASH_PROXY_BASE_SHAPE, FieldShape};

/// String-preservation field shape for ShadowQUIC Clash proxies.
pub(super) const FIELD_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("username", FieldShape::String),
        ("password", FieldShape::String),
        ("sni", FieldShape::String),
        ("alpn", FieldShape::Array(&FieldShape::String)),
        ("congestion-controller", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_SHAPE],
};

fn map_congestion_control(value: Option<&str>) -> Result<Option<&'static str>, ProtocolError> {
    let Some(cc) = value else {
        return Ok(None);
    };
    match cc {
        "reno" | "new_reno" => Ok(Some("new_reno")),
        "bbr" => Ok(Some("bbr")),
        "cubic" => Ok(Some("cubic")),
        _ => Err(ProtocolError::new(format!(
            "Hiddify sing-box does not support shadowquic congestion-controller \"{cc}\""
        ))),
    }
}

pub(super) fn convert(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    let name = required_str(proxy, "name", "name")?;
    let server = required_str(proxy, "server", "server")?;
    let port = required_number(proxy, "port", "port")?;
    validate_dial_fields(proxy)?;

    let username = required_min_len_str(proxy, "username", "username", 1)?;
    let password = required_min_len_str(proxy, "password", "password", 1)?;
    let sni = optional_str(proxy, "sni", "sni")?;
    let alpn = optional_string_array(proxy, "alpn", "alpn")?;
    let udp_over_stream = optional_bool(proxy, "udp-over-stream", "udp-over-stream")?;
    let zero_rtt = optional_bool(proxy, "zero-rtt", "zero-rtt")?;
    let congestion_control = map_congestion_control(optional_str(
        proxy,
        "congestion-controller",
        "congestion-controller",
    )?)?;

    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String("shadowquic".to_owned()));
    out.insert("tag".to_owned(), Value::String(name.to_owned()));
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    out.insert("server_port".to_owned(), port);
    insert_dial_fields(&mut out, proxy)?;
    insert_network_field(&mut out, proxy)?;
    out.insert("username".to_owned(), Value::String(username.to_owned()));
    out.insert("password".to_owned(), Value::String(password.to_owned()));
    insert_str(&mut out, "server_name", sni);
    insert_string_array(&mut out, "alpn", alpn);
    insert_str(&mut out, "congestion_control", congestion_control);
    insert_true(&mut out, "udp_over_stream", udp_over_stream);
    insert_true(&mut out, "zero_rtt_handshake", zero_rtt);

    Ok(as_outbound(Value::Object(out)))
}
