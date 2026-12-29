//! Converters for TLS-based stream and QUIC protocols: `hysteria`, `hysteria2`, `trojan`, `tuic`.

use serde_json::{Map, Value};

use super::validation;
use crate::common::{self, dial, multiplex, tls, transport};
use crate::envelope::{self, ConvertedProxy};
use crate::protocols::ProtocolError;

const HYSTERIA_PROTOCOLS: &[&str] = &["udp", "wechat-video", "faketcp"];
const TUIC_UDP_RELAY_MODES: &[&str] = &["native", "quic"];
const TUIC_CONGESTION_CONTROLS: &[&str] = &["cubic", "new_reno", "bbr"];

pub(super) fn convert_hysteria(
    proxy: &Map<String, Value>,
) -> Result<ConvertedProxy, ProtocolError> {
    validation::validate_base_tls_extras(proxy)?;
    let mut out = validation::build_outbound_header(proxy, "hysteria")?;
    dial::insert_network_field(&mut out, proxy)?;

    let protocol = validation::required_enum(proxy, "protocol", "protocol", HYSTERIA_PROTOCOLS)?;
    if protocol != "udp" {
        return Err(ProtocolError::new(format!(
            "sing-box does not support the Hysteria protocol \"{protocol}\""
        )));
    }

    let up = common::required_str(proxy, "up", "up")?;
    let down = common::required_str(proxy, "down", "down")?;
    out.insert("up".to_owned(), Value::String(up.to_owned()));
    out.insert("down".to_owned(), Value::String(down.to_owned()));
    validation::insert_optional_str(&mut out, "obfs", proxy, "obfs")?;
    validation::insert_optional_str(&mut out, "auth_str", proxy, "auth-str")?;
    out.insert("tls".to_owned(), tls::convert_tls(proxy)?);

    Ok(envelope::as_outbound(Value::Object(out)))
}

/// Parses a Clash bandwidth string like `"100 Mbps"` matching JavaScript `parseInt(speed, 10)`.
fn parse_mbps(speed: &str) -> Option<u64> {
    let trimmed = speed.trim_start();
    let (negative, rest) = trimmed.strip_prefix('-').map_or_else(
        || (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
        |after| (true, after),
    );
    let digit_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digit_len == 0 {
        return None;
    }
    let digits = &rest[..digit_len];
    let magnitude = digits.parse::<u64>().ok()?;
    if negative && magnitude > 0 {
        return None;
    }
    Some(magnitude)
}

const MAX_SERVER_PORTS: usize = 1024;

/// Expands Clash port sets/ranges into sing-box `start:end` ranges.
fn parse_server_ports(ports: &str) -> Result<Option<Vec<Value>>, ProtocolError> {
    let mut parsed = Vec::new();
    for part in ports.split(['/', ',']).filter(|item| !item.is_empty()) {
        if parsed.len() >= MAX_SERVER_PORTS {
            return Err(ProtocolError::field("ports", "too many port entries"));
        }
        let range = if part.contains('-') {
            part.replace('-', ":")
        } else {
            format!("{part}:{part}")
        };
        parsed.push(Value::String(range));
    }
    Ok((!parsed.is_empty()).then_some(parsed))
}

pub(super) fn convert_hysteria2(
    proxy: &Map<String, Value>,
) -> Result<ConvertedProxy, ProtocolError> {
    validation::validate_base_tls_extras(proxy)?;
    let mut out = validation::build_outbound_header(proxy, "hysteria2")?;
    dial::insert_network_field(&mut out, proxy)?;

    if let Some(ports) = common::optional_str(proxy, "ports", "ports")?
        && let Some(parsed) = parse_server_ports(ports)?
    {
        out.insert("server_ports".to_owned(), Value::Array(parsed));
    }
    validation::insert_optional_str(&mut out, "hop_interval", proxy, "hop-interval")?;
    if let Some(up) = common::optional_str(proxy, "up", "up")?
        && let Some(mbps) = parse_mbps(up)
    {
        out.insert("up_mbps".to_owned(), Value::Number(mbps.into()));
    }
    if let Some(down) = common::optional_str(proxy, "down", "down")?
        && let Some(mbps) = parse_mbps(down)
    {
        out.insert("down_mbps".to_owned(), Value::Number(mbps.into()));
    }

    let password = common::required_str(proxy, "password", "password")?;
    out.insert("password".to_owned(), Value::String(password.to_owned()));

    let obfs = common::optional_str(proxy, "obfs", "obfs")?;
    let obfs_password = common::optional_str(proxy, "obfs-password", "obfs-password")?;
    if let (Some(obfs_type), Some(obfs_pass)) = (obfs, obfs_password) {
        let mut obfs_obj = Map::new();
        obfs_obj.insert("type".to_owned(), Value::String(obfs_type.to_owned()));
        obfs_obj.insert("password".to_owned(), Value::String(obfs_pass.to_owned()));
        out.insert("obfs".to_owned(), Value::Object(obfs_obj));
    }

    out.insert("tls".to_owned(), tls::convert_tls(proxy)?);
    Ok(envelope::as_outbound(Value::Object(out)))
}

pub(super) fn convert_trojan(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    validation::validate_base_transport_extras(proxy)?;
    let mut out = validation::build_outbound_header(proxy, "trojan")?;
    dial::insert_network_field(&mut out, proxy)?;

    let password = common::required_str(proxy, "password", "password")?;
    out.insert("password".to_owned(), Value::String(password.to_owned()));
    common::insert_if_some(&mut out, "transport", transport::convert_transport(proxy)?);
    common::insert_if_some(
        &mut out,
        "multiplex",
        multiplex::convert_multiplex(proxy.get("smux"))?,
    );
    out.insert("tls".to_owned(), tls::convert_tls(proxy)?);

    Ok(envelope::as_outbound(Value::Object(out)))
}

pub(super) fn convert_tuic(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    validation::validate_base_tls_extras(proxy)?;
    let mut out = validation::build_outbound_header(proxy, "tuic")?;
    dial::insert_network_field(&mut out, proxy)?;

    let uuid = common::required_str(proxy, "uuid", "uuid")?;
    let password = common::optional_str(proxy, "password", "password")?;
    let heartbeat = common::optional_number(proxy, "heartbeat-interval", "heartbeat-interval")?;
    let reduce_rtt = common::optional_bool(proxy, "reduce-rtt", "reduce-rtt")?;
    let udp_relay_mode = validation::optional_enum(
        proxy,
        "udp-relay-mode",
        "udp-relay-mode",
        TUIC_UDP_RELAY_MODES,
    )?;
    let congestion = validation::optional_enum(
        proxy,
        "congestion-controller",
        "congestion-controller",
        TUIC_CONGESTION_CONTROLS,
    )?;
    // sing-box rejects udp_over_stream combined with udp_relay_mode; UDP-over-stream wins.
    let udp_over_stream =
        common::optional_bool(proxy, "udp-over-stream", "udp-over-stream")? == Some(true);

    out.insert("uuid".to_owned(), Value::String(uuid.to_owned()));
    if let Some(pass) = password {
        out.insert("password".to_owned(), Value::String(pass.to_owned()));
    }
    if let Some(ms) = heartbeat
        && let Some(val) = ms.as_f64()
    {
        out.insert(
            "heartbeat".to_owned(),
            Value::String(format!("{}s", validation::format_js_number(val / 1000.0))),
        );
    }
    if reduce_rtt == Some(true) {
        out.insert("zero_rtt_handshake".to_owned(), Value::Bool(true));
    }
    if !udp_over_stream && let Some(mode) = udp_relay_mode {
        out.insert("udp_relay_mode".to_owned(), Value::String(mode.to_owned()));
    }
    if let Some(cc) = congestion {
        out.insert(
            "congestion_control".to_owned(),
            Value::String(cc.to_owned()),
        );
    }
    if udp_over_stream {
        out.insert("udp_over_stream".to_owned(), Value::Bool(true));
    }
    out.insert("tls".to_owned(), tls::convert_tls(proxy)?);

    Ok(envelope::as_outbound(Value::Object(out)))
}
