//! Endpoint converters for `tailscale` and TLS-only TUN `openvpn`.

use serde_json::{Map, Value};

use super::validation;
use crate::common::{self, dial};
use crate::envelope::{self, ConvertedProxy};
use crate::protocols::ProtocolError;

const OPENVPN_DEFAULT_PORT: u64 = 1194;
const OPENVPN_PROTOS: &[&str] = &["udp", "tcp"];

pub(super) fn convert_tailscale(
    proxy: &Map<String, Value>,
) -> Result<ConvertedProxy, ProtocolError> {
    let mut out = validation::build_dial_only_header(proxy, "tailscale")?;
    validation::insert_optional_str(&mut out, "auth_key", proxy, "auth-key")?;
    validation::insert_optional_str(&mut out, "control_url", proxy, "control-url")?;
    validation::insert_optional_str(&mut out, "state_directory", proxy, "state-dir")?;
    validation::insert_optional_bool(&mut out, "ephemeral", proxy, "ephemeral")?;
    validation::insert_optional_str(&mut out, "hostname", proxy, "hostname")?;
    validation::insert_optional_bool(&mut out, "accept_routes", proxy, "accept-routes")?;
    validation::insert_optional_str(&mut out, "exit_node", proxy, "exit-node")?;
    validation::insert_optional_bool(
        &mut out,
        "exit_node_allow_lan_access",
        proxy,
        "exit-node-allow-lan-access",
    )?;
    Ok(envelope::as_endpoint(Value::Object(out)))
}

fn build_control_wrap(proxy: &Map<String, Value>) -> Result<Option<Value>, ProtocolError> {
    let tls_auth = common::optional_str(proxy, "tls-auth", "tls-auth")?;
    let tls_crypt = common::optional_str(proxy, "tls-crypt", "tls-crypt")?;
    let tls_crypt_v2 = common::optional_str(proxy, "tls-crypt-v2", "tls-crypt-v2")?;
    let key_direction = common::optional_str(proxy, "key-direction", "key-direction")?;

    let mut wrap = Map::new();
    if let Some(key) = tls_crypt_v2 {
        wrap.insert("type".to_owned(), Value::String("tls_crypt_v2".to_owned()));
        wrap.insert(
            "key".to_owned(),
            Value::Array(vec![Value::String(key.to_owned())]),
        );
        return Ok(Some(Value::Object(wrap)));
    }
    if let Some(key) = tls_crypt {
        wrap.insert("type".to_owned(), Value::String("tls_crypt".to_owned()));
        wrap.insert(
            "key".to_owned(),
            Value::Array(vec![Value::String(key.to_owned())]),
        );
        return Ok(Some(Value::Object(wrap)));
    }
    if let Some(key) = tls_auth {
        wrap.insert("type".to_owned(), Value::String("tls_auth".to_owned()));
        wrap.insert(
            "key".to_owned(),
            Value::Array(vec![Value::String(key.to_owned())]),
        );
        // mihomo's default "bidirectional" has no sing-box equivalent.
        if let Some(dir @ ("server" | "client")) = key_direction {
            wrap.insert("direction".to_owned(), Value::String(dir.to_owned()));
        }
        return Ok(Some(Value::Object(wrap)));
    }
    Ok(None)
}

pub(super) fn convert_openvpn(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    let name = common::required_str(proxy, "name", "name")?;
    let server = common::required_str(proxy, "server", "server")?;
    let port = common::optional_number(proxy, "port", "port")?
        .unwrap_or_else(|| Value::Number(OPENVPN_DEFAULT_PORT.into()));
    validation::validate_udp_and_ip_version(proxy)?;

    let dev = common::optional_str(proxy, "dev", "dev")?;
    if let Some(device) = dev
        && device != "tun"
    {
        return Err(ProtocolError::new(format!(
            "sing-box does not support the OpenVPN device \"{device}\""
        )));
    }

    let proto = validation::optional_enum(proxy, "proto", "proto", OPENVPN_PROTOS)?;
    let ca = common::optional_str(proxy, "ca", "ca")?;
    let cert = common::optional_str(proxy, "cert", "cert")?;
    let key = common::optional_str(proxy, "key", "key")?;
    let control_wrap = build_control_wrap(proxy)?;
    let cipher = common::optional_str(proxy, "cipher", "cipher")?;
    let fallback = common::optional_str(proxy, "data-ciphers-fallback", "data-ciphers-fallback")?;
    let ping = common::optional_number(proxy, "ping", "ping")?;
    let ping_restart = common::optional_number(proxy, "ping-restart", "ping-restart")?;
    let handshake_timeout =
        common::optional_number(proxy, "handshake-timeout", "handshake-timeout")?;

    let mut out = Map::new();
    out.insert(
        "type".to_owned(),
        Value::String("openvpn-client".to_owned()),
    );
    out.insert("tag".to_owned(), Value::String(name.to_owned()));
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    out.insert("server_port".to_owned(), port);
    dial::insert_dial_fields(&mut out, proxy)?;
    // OpenVPN's `network` selects its transport protocol (`proto`), never `udp: false`.
    if let Some(network) = proto {
        out.insert("network".to_owned(), Value::String(network.to_owned()));
    }
    validation::insert_optional_str(&mut out, "username", proxy, "username")?;
    validation::insert_optional_str(&mut out, "password", proxy, "password")?;

    let mut tls_obj = Map::new();
    if let Some(pem) = ca {
        tls_obj.insert(
            "certificate".to_owned(),
            Value::Array(vec![Value::String(pem.to_owned())]),
        );
    }
    if let Some(pem) = cert {
        tls_obj.insert(
            "client_certificate".to_owned(),
            Value::Array(vec![Value::String(pem.to_owned())]),
        );
    }
    if let Some(pem) = key {
        tls_obj.insert(
            "client_key".to_owned(),
            Value::Array(vec![Value::String(pem.to_owned())]),
        );
    }
    common::insert_if_some(&mut tls_obj, "control_wrap", control_wrap);
    out.insert("tls".to_owned(), Value::Object(tls_obj));

    validation::insert_optional_string_array(&mut out, "data_ciphers", proxy, "data-ciphers")?;
    if let Some(selected) = fallback.or(cipher) {
        out.insert(
            "data_ciphers_fallback".to_owned(),
            Value::String(selected.to_owned()),
        );
    }
    validation::insert_optional_str(&mut out, "auth", proxy, "auth")?;
    validation::insert_optional_str(&mut out, "compression_lzo", proxy, "comp-lzo")?;
    validation::insert_optional_number(&mut out, "mtu", proxy, "mtu")?;
    common::insert_if_some(
        &mut out,
        "ping_interval",
        ping.as_ref()
            .and_then(|val| validation::format_duration_seconds(val, true))
            .map(Value::String),
    );
    common::insert_if_some(
        &mut out,
        "ping_restart",
        ping_restart
            .as_ref()
            .and_then(|val| validation::format_duration_seconds(val, true))
            .map(Value::String),
    );
    common::insert_if_some(
        &mut out,
        "handshake_window",
        handshake_timeout
            .as_ref()
            .and_then(|val| validation::format_duration_seconds(val, true))
            .map(Value::String),
    );

    Ok(envelope::as_endpoint(Value::Object(out)))
}
