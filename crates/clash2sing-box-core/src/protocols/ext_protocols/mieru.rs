//! Hiddify Mieru protocol converter.

use serde_json::{Map, Value};

use super::helpers::{
    insert_str, optional_int_in_range, required_min_len_str, validate_dial_fields,
};
use crate::common::dial::{insert_dial_fields, insert_network_field};
use crate::common::{insert_if_some, optional_str, required_str};
use crate::envelope::{ConvertedProxy, as_outbound};
use crate::protocols::ProtocolError;
use crate::schema_shape::{CLASH_PROXY_BASE_SHAPE, FieldShape};

const ACCEPTED_MULTIPLEXING: &[&str] = &[
    "DEFAULT",
    "MULTIPLEXING_DEFAULT",
    "LOW",
    "MULTIPLEXING_LOW",
    "MEDIUM",
    "MULTIPLEXING_MEDIUM",
    "MIDDLE",
    "MULTIPLEXING_MIDDLE",
    "HIGH",
    "MULTIPLEXING_HIGH",
];

const ACCEPTED_HANDSHAKE_MODES: &[&str] = &[
    "DEFAULT",
    "HANDSHAKE_DEFAULT",
    "STANDARD",
    "HANDSHAKE_STANDARD",
    "NO_WAIT",
    "NOWAIT",
    "HANDSHAKE_NO_WAIT",
];

/// String-preservation field shape for Mieru Clash proxies.
pub(super) const FIELD_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("port-range", FieldShape::String),
        ("transport", FieldShape::String),
        ("username", FieldShape::String),
        ("password", FieldShape::String),
        ("multiplexing", FieldShape::String),
        ("handshake-mode", FieldShape::String),
        ("traffic-pattern", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_SHAPE],
};

fn is_valid_port_range(port_range: &str) -> bool {
    let Some((start, end)) = port_range.split_once('-') else {
        return false;
    };
    if start.is_empty()
        || end.is_empty()
        || !start.bytes().all(|b| b.is_ascii_digit())
        || !end.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let (Ok(begin), Ok(finish)) = (start.parse::<u32>(), end.parse::<u32>()) else {
        return false;
    };
    begin >= 1 && finish <= 65535 && begin <= finish
}

pub(super) fn convert(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    let name = required_str(proxy, "name", "name")?;
    let server = required_str(proxy, "server", "server")?;
    let port = optional_int_in_range(proxy, "port", "port", 1, 65535)?;
    let port_range = optional_str(proxy, "port-range", "port-range")?;
    let transport = required_str(proxy, "transport", "transport")?;
    let username = required_min_len_str(proxy, "username", "username", 1)?;
    let password = required_min_len_str(proxy, "password", "password", 1)?;
    let raw_multiplexing = optional_str(proxy, "multiplexing", "multiplexing")?;
    let raw_handshake_mode = optional_str(proxy, "handshake-mode", "handshake-mode")?;
    optional_str(proxy, "traffic-pattern", "traffic-pattern")?;
    validate_dial_fields(proxy)?;

    if port.is_some() == port_range.is_some() {
        return Err(ProtocolError::new(
            "mieru requires exactly one of \"port\" or \"port-range\"",
        ));
    }
    if let Some(range) = port_range
        && !is_valid_port_range(range)
    {
        return Err(ProtocolError::new(format!(
            "invalid mieru port-range \"{range}\""
        )));
    }

    let protocol = transport.to_ascii_uppercase();
    if protocol != "TCP" && protocol != "UDP" {
        return Err(ProtocolError::new(format!(
            "mieru transport must be TCP or UDP, got \"{transport}\""
        )));
    }

    let multiplexing = raw_multiplexing.filter(|value| !value.is_empty());
    if let Some(mux) = multiplexing
        && !ACCEPTED_MULTIPLEXING.contains(&mux.to_ascii_uppercase().as_str())
    {
        return Err(ProtocolError::new(format!(
            "Hiddify sing-box does not support mieru multiplexing \"{mux}\""
        )));
    }

    let handshake_mode = raw_handshake_mode.filter(|value| !value.is_empty());
    if let Some(mode) = handshake_mode
        && !ACCEPTED_HANDSHAKE_MODES.contains(&mode.to_ascii_uppercase().as_str())
    {
        return Err(ProtocolError::new(format!(
            "Hiddify sing-box does not support mieru handshake-mode \"{mode}\""
        )));
    }

    let mut binding = Map::new();
    binding.insert("protocol".to_owned(), Value::String(protocol));
    insert_if_some(&mut binding, "port", port);
    insert_str(&mut binding, "portRange", port_range);

    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String("mieru".to_owned()));
    out.insert("tag".to_owned(), Value::String(name.to_owned()));
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    insert_dial_fields(&mut out, proxy)?;
    insert_network_field(&mut out, proxy)?;
    out.insert(
        "portBindings".to_owned(),
        Value::Array(vec![Value::Object(binding)]),
    );
    out.insert("username".to_owned(), Value::String(username.to_owned()));
    out.insert("password".to_owned(), Value::String(password.to_owned()));
    insert_str(&mut out, "multiplexing", multiplexing);
    insert_str(&mut out, "handshake_mode", handshake_mode);

    Ok(as_outbound(Value::Object(out)))
}
