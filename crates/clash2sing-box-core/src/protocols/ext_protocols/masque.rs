//! Hiddify MASQUE protocol converter.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr as _;

use serde_json::{Map, Value};

use super::helpers::{
    format_json_number, insert_str, optional_positive_int, required_min_len_str, required_number,
    validate_dial_fields,
};
use crate::common::dial::insert_dial_fields;
use crate::common::{insert_if_some, optional_bool, optional_str, required_str};
use crate::envelope::{ConvertedProxy, as_outbound};
use crate::protocols::ProtocolError;
use crate::schema_shape::{CLASH_PROXY_BASE_SHAPE, FieldShape};

/// String-preservation field shape for MASQUE Clash proxies.
pub(super) const FIELD_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("private-key", FieldShape::String),
        ("public-key", FieldShape::String),
        ("ip", FieldShape::String),
        ("ipv6", FieldShape::String),
        ("uri", FieldShape::String),
        ("sni", FieldShape::String),
        ("network", FieldShape::String),
    ],
    extends: &[&CLASH_PROXY_BASE_SHAPE],
};

fn strip_cidr(address: &str) -> &str {
    match address.split_once('/') {
        Some((ip, _)) => ip,
        None => address,
    }
}

fn parse_tunnel_addresses<'a>(
    ip: Option<&'a str>,
    ipv6: Option<&'a str>,
) -> Result<(Option<&'a str>, Option<&'a str>), ProtocolError> {
    let parsed_v4 = match ip {
        Some(raw) => {
            let bare = strip_cidr(raw);
            if Ipv4Addr::from_str(bare).is_err() {
                return Err(ProtocolError::new(format!(
                    "invalid MASQUE IPv4 address \"{raw}\""
                )));
            }
            Some(bare)
        }
        None => None,
    };
    let parsed_v6 = match ipv6 {
        Some(raw) => {
            let bare = strip_cidr(raw);
            if Ipv6Addr::from_str(bare).is_err() {
                return Err(ProtocolError::new(format!(
                    "invalid MASQUE IPv6 address \"{raw}\""
                )));
            }
            Some(bare)
        }
        None => None,
    };
    if parsed_v4.is_none() && parsed_v6.is_none() {
        return Err(ProtocolError::new("MASQUE requires \"ip\" or \"ipv6\""));
    }
    Ok((parsed_v4, parsed_v6))
}

fn parse_server_endpoint(server: &str, port: &Value) -> Result<(bool, String), ProtocolError> {
    let bare = server
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(server);
    let port_text = format_json_number(port);
    if Ipv4Addr::from_str(bare).is_ok() {
        return Ok((false, format!("{bare}:{port_text}")));
    }
    if Ipv6Addr::from_str(bare).is_ok() {
        return Ok((true, format!("[{bare}]:{port_text}")));
    }
    Err(ProtocolError::new(
        "Hiddify sing-box requires an IP address for MASQUE \"server\"",
    ))
}

pub(super) fn convert(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    let name = required_str(proxy, "name", "name")?;
    let server = required_str(proxy, "server", "server")?;
    let port = required_number(proxy, "port", "port")?;
    validate_dial_fields(proxy)?;

    let private_key = required_min_len_str(proxy, "private-key", "private-key", 1)?;
    let public_key = optional_str(proxy, "public-key", "public-key")?;
    let ip = optional_str(proxy, "ip", "ip")?;
    let ipv6 = optional_str(proxy, "ipv6", "ipv6")?;
    optional_str(proxy, "uri", "uri")?;
    let sni = optional_str(proxy, "sni", "sni")?;
    let mtu = optional_positive_int(proxy, "mtu", "mtu")?;
    let skip_cert_verify = optional_bool(proxy, "skip-cert-verify", "skip-cert-verify")?;
    let network = optional_str(proxy, "network", "network")?;

    if let Some(net) = network
        && net != "h3"
        && net != "h2"
    {
        return Err(ProtocolError::new(format!(
            "Hiddify sing-box does not support MASQUE network \"{net}\""
        )));
    }

    let (ipv4_addr, ipv6_addr) = parse_tunnel_addresses(ip, ipv6)?;
    let (is_ipv6, endpoint) = parse_server_endpoint(server, &port)?;
    let vhttp = if network == Some("h2") { "h2" } else { "h3" };

    let mut device = Map::new();
    device.insert(
        "private_key".to_owned(),
        Value::String(private_key.to_owned()),
    );
    insert_str(&mut device, "endpoint_public_key", public_key);
    insert_str(&mut device, "ipv4", ipv4_addr);
    insert_str(&mut device, "ipv6", ipv6_addr);
    if is_ipv6 {
        device.insert("endpoint_v6".to_owned(), Value::String(endpoint.clone()));
        // In h2 mode Hiddify reads endpoint_h2_v4/v6 instead of endpoint_v4/v6.
        if vhttp == "h2" {
            device.insert("endpoint_h2_v6".to_owned(), Value::String(endpoint));
        }
    } else {
        device.insert("endpoint_v4".to_owned(), Value::String(endpoint.clone()));
        if vhttp == "h2" {
            device.insert("endpoint_h2_v4".to_owned(), Value::String(endpoint));
        }
    }

    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String("masque".to_owned()));
    out.insert("tag".to_owned(), Value::String(name.to_owned()));
    insert_dial_fields(&mut out, proxy)?;
    out.insert("vhttp".to_owned(), Value::String(vhttp.to_owned()));
    if is_ipv6 {
        out.insert("use_ipv6".to_owned(), Value::Bool(true));
    }
    insert_str(&mut out, "server_name", sni);
    insert_if_some(&mut out, "mtu", mtu);
    if skip_cert_verify == Some(true) {
        let mut tls = Map::new();
        tls.insert("insecure".to_owned(), Value::Bool(true));
        out.insert("tls".to_owned(), Value::Object(tls));
    }
    out.insert("device".to_owned(), Value::Object(device));

    Ok(as_outbound(Value::Object(out)))
}
