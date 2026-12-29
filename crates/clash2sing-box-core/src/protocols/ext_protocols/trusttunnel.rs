//! Hiddify TrustTunnel protocol converter.

use serde_json::{Map, Value};

use super::helpers::{
    insert_str, insert_true, required_min_len_str, required_number, validate_dial_fields,
    validate_tls_fields,
};
use crate::common::dial::insert_dial_fields;
use crate::common::tls::convert_tls;
use crate::common::{optional_bool, optional_str, required_str};
use crate::envelope::{ConvertedProxy, as_outbound};
use crate::protocols::ProtocolError;
use crate::schema_shape::{CLASH_PROXY_BASE_TLS_SHAPE, FieldShape};

/// String-preservation field shape for TrustTunnel Clash proxies.
pub(super) const FIELD_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("username", FieldShape::String),
        ("password", FieldShape::String),
        ("congestion-controller", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_TLS_SHAPE],
};

pub(super) fn convert(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    let name = required_str(proxy, "name", "name")?;
    let server = required_str(proxy, "server", "server")?;
    let port = required_number(proxy, "port", "port")?;
    validate_dial_fields(proxy)?;
    validate_tls_fields(proxy)?;

    let username = required_min_len_str(proxy, "username", "username", 1)?;
    let password = required_min_len_str(proxy, "password", "password", 1)?;
    let health_check = optional_bool(proxy, "health-check", "health-check")?;
    let quic = optional_bool(proxy, "quic", "quic")?;
    let congestion_control = optional_str(proxy, "congestion-controller", "congestion-controller")?;
    let tls = convert_tls(proxy)?;

    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String("trusttunnel".to_owned()));
    out.insert("tag".to_owned(), Value::String(name.to_owned()));
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    out.insert("server_port".to_owned(), port);
    insert_dial_fields(&mut out, proxy)?;
    out.insert("username".to_owned(), Value::String(username.to_owned()));
    out.insert("password".to_owned(), Value::String(password.to_owned()));
    insert_true(&mut out, "health_check", health_check);
    insert_true(&mut out, "quic", quic);
    insert_str(&mut out, "quic_congestion_control", congestion_control);
    out.insert("tls".to_owned(), tls);

    Ok(as_outbound(Value::Object(out)))
}
