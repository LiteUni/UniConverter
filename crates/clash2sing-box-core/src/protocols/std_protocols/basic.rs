//! Converters for `anytls`, `direct`, `reject`, `http`, `socks5`, and `ssh`.

use serde_json::{Map, Value};

use super::validation;
use crate::common::{self, dial, tls};
use crate::envelope::{self, ConvertedProxy};
use crate::protocols::ProtocolError;

pub(super) fn convert_anytls(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    validation::validate_base_tls_extras(proxy)?;
    let mut out = validation::build_outbound_header(proxy, "anytls")?;
    // AnyTLS manages its own session pool and sing-box aborts when tcp_fast_open is set.
    out.remove("tcp_fast_open");

    let password = common::required_str(proxy, "password", "password")?;
    out.insert("password".to_owned(), Value::String(password.to_owned()));
    out.insert("tls".to_owned(), tls::convert_tls(proxy)?);

    if let Some(interval) = common::optional_number(
        proxy,
        "idle-session-check-interval",
        "idle-session-check-interval",
    )? {
        common::insert_if_some(
            &mut out,
            "idle_session_check_interval",
            validation::format_duration_seconds(&interval, false).map(Value::String),
        );
    }
    if let Some(timeout) =
        common::optional_number(proxy, "idle-session-timeout", "idle-session-timeout")?
    {
        common::insert_if_some(
            &mut out,
            "idle_session_timeout",
            validation::format_duration_seconds(&timeout, false).map(Value::String),
        );
    }
    validation::insert_optional_number(&mut out, "min_idle_session", proxy, "min-idle-session")?;

    Ok(envelope::as_outbound(Value::Object(out)))
}

pub(super) fn convert_direct(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    let out = validation::build_dial_only_header(proxy, "direct")?;
    Ok(envelope::as_outbound(Value::Object(out)))
}

pub(super) fn convert_reject(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    let name = common::required_str(proxy, "name", "name")?;
    validation::validate_dial_fields(proxy)?;

    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String("block".to_owned()));
    out.insert("tag".to_owned(), Value::String(name.to_owned()));
    Ok(envelope::as_outbound(Value::Object(out)))
}

pub(super) fn convert_http(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    let tls_enabled = validation::validate_base_tls_extras(proxy)?;
    let mut out = validation::build_outbound_header(proxy, "http")?;
    validation::insert_optional_auth(&mut out, proxy)?;
    if tls_enabled {
        out.insert("tls".to_owned(), tls::convert_tls(proxy)?);
    } else {
        validation::validate_tls_body(proxy)?;
    }
    Ok(envelope::as_outbound(Value::Object(out)))
}

pub(super) fn convert_socks5(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    let tls_enabled = validation::validate_all_tls_fields(proxy)?;
    let mut out = validation::build_outbound_header(proxy, "socks")?;
    dial::insert_network_field(&mut out, proxy)?;
    validation::insert_optional_auth(&mut out, proxy)?;
    if tls_enabled {
        return Err(ProtocolError::new(
            "sing-box does not support a TLS layer on SOCKS",
        ));
    }
    Ok(envelope::as_outbound(Value::Object(out)))
}

pub(super) fn convert_ssh(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    let mut out = validation::build_outbound_header(proxy, "ssh")?;
    let username = common::required_str(proxy, "username", "username")?;
    out.insert("user".to_owned(), Value::String(username.to_owned()));
    validation::insert_optional_str(&mut out, "password", proxy, "password")?;
    validation::insert_optional_str(&mut out, "private_key", proxy, "private-key")?;
    validation::insert_optional_str(
        &mut out,
        "private_key_passphrase",
        proxy,
        "private-key-passphrase",
    )?;
    validation::insert_optional_string_array(&mut out, "host_key", proxy, "host-key")?;
    validation::insert_optional_string_array(
        &mut out,
        "host_key_algorithms",
        proxy,
        "host-key-algorithms",
    )?;
    Ok(envelope::as_outbound(Value::Object(out)))
}
