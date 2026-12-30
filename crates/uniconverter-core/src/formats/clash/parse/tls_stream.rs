//! Clash parsers for `hysteria`, `hysteria2`, `trojan`, and `tuic`.

use serde_json::{Map, Value};

use super::super::common;
use super::v2ray;
use crate::ir::{
    Hysteria2Proxy, HysteriaProxy, IrNode, IrProtocol, PortRange, TrojanProxy, TuicProxy,
};
use crate::wire::helpers::{self, FieldError};

const HYSTERIA_PROTOCOLS: &[&str] = &["udp", "wechat-video", "faketcp"];
const TUIC_UDP_RELAY_MODES: &[&str] = &["native", "quic"];
const TUIC_CONGESTION_CONTROLS: &[&str] = &["cubic", "new_reno", "bbr"];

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
    let magnitude = rest[..digit_len].parse::<u64>().ok()?;
    if negative && magnitude > 0 {
        return None;
    }
    Some(magnitude)
}

fn parse_server_ports(ports: &str) -> Result<Vec<PortRange>, FieldError> {
    let mut parsed = Vec::new();
    for part in ports.split(['/', ',']).filter(|item| !item.is_empty()) {
        if parsed.len() >= common::MAX_SERVER_PORTS {
            return Err(FieldError::field("ports", "too many port entries"));
        }
        parsed.push(common::parse_port_range(part, "ports")?);
    }
    Ok(parsed)
}

pub(super) fn parse_hysteria(
    proxy: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let server = helpers::required_str(proxy, "server", "server")?;
    let port = helpers::required_u16_port(proxy, "port", "port")?;
    let dial = common::parse_dial(proxy)?;
    let protocol = common::required_enum_str(proxy, "protocol", "protocol", HYSTERIA_PROTOCOLS)?;
    let up = helpers::required_str(proxy, "up", "up")?;
    let down = helpers::required_str(proxy, "down", "down")?;
    let obfs = helpers::optional_str(proxy, "obfs", "obfs")?.map(str::to_owned);
    let auth_str = helpers::optional_str(proxy, "auth-str", "auth-str")?.map(str::to_owned);
    let tls_opts = common::parse_tls_fields(proxy, true, tag, warnings)?;

    Ok(IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::Hysteria(HysteriaProxy {
            server: server.to_owned(),
            port,
            protocol: Some(protocol.to_owned()),
            up: up.to_owned(),
            down: down.to_owned(),
            obfs,
            auth_str,
            tls: tls_opts,
        }),
        dial,
        auxiliary: false,
    })
}

pub(super) fn parse_hysteria2(
    proxy: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let server = helpers::required_str(proxy, "server", "server")?;
    let port = helpers::required_u16_port(proxy, "port", "port")?;
    let dial = common::parse_dial(proxy)?;
    let server_ports = match helpers::optional_str(proxy, "ports", "ports")? {
        Some(raw) => parse_server_ports(raw)?,
        None => Vec::new(),
    };
    let hop_interval =
        helpers::optional_str(proxy, "hop-interval", "hop-interval")?.map(str::to_owned);
    let up_mbps = helpers::optional_str(proxy, "up", "up")?.and_then(parse_mbps);
    let down_mbps = helpers::optional_str(proxy, "down", "down")?.and_then(parse_mbps);
    let password = helpers::required_str(proxy, "password", "password")?;
    let obfs = helpers::optional_str(proxy, "obfs", "obfs")?;
    let obfs_password = helpers::optional_str(proxy, "obfs-password", "obfs-password")?;
    let obfs_salamander_password = match (obfs, obfs_password) {
        (Some("salamander"), Some(pass)) => Some(pass.to_owned()),
        (Some("salamander"), None) => {
            warnings.push(format!(
                "proxy \"{tag}\": ignored hysteria2 salamander obfs without \"obfs-password\""
            ));
            None
        }
        (Some(other), _) => {
            return Err(FieldError::field(
                "obfs",
                format!("unsupported hysteria2 obfs \"{other}\""),
            ));
        }
        (None, _) => None,
    };
    let tls_opts = common::parse_tls_fields(proxy, true, tag, warnings)?;

    Ok(IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::Hysteria2(Hysteria2Proxy {
            server: server.to_owned(),
            port,
            server_ports,
            hop_interval,
            up_mbps,
            down_mbps,
            password: password.to_owned(),
            obfs_salamander_password,
            tls: tls_opts,
        }),
        dial,
        auxiliary: false,
    })
}

pub(super) fn parse_trojan(
    proxy: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let server = helpers::required_str(proxy, "server", "server")?;
    let port = helpers::required_u16_port(proxy, "port", "port")?;
    let dial = common::parse_dial(proxy)?;
    let password = helpers::required_str(proxy, "password", "password")?;
    let transport = v2ray::parse_base_transport(proxy)?;
    let multiplex = common::parse_multiplex(proxy.get("smux"))?;
    let tls_opts = common::parse_tls_fields(proxy, true, tag, warnings)?;

    Ok(IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::Trojan(Box::new(TrojanProxy {
            server: server.to_owned(),
            port,
            password: password.to_owned(),
            transport,
            tls: Some(tls_opts),
            multiplex,
        })),
        dial,
        auxiliary: false,
    })
}

pub(super) fn parse_tuic(
    proxy: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let server = helpers::required_str(proxy, "server", "server")?;
    let port = helpers::required_u16_port(proxy, "port", "port")?;
    let dial = common::parse_dial(proxy)?;
    let uuid = helpers::required_str(proxy, "uuid", "uuid")?;
    let password = helpers::optional_str(proxy, "password", "password")?.map(str::to_owned);
    let heartbeat_ms = helpers::optional_u64(proxy, "heartbeat-interval", "heartbeat-interval")?;
    let zero_rtt_handshake = helpers::optional_bool(proxy, "reduce-rtt", "reduce-rtt")?;
    let udp_relay_mode = common::optional_enum_str(
        proxy,
        "udp-relay-mode",
        "udp-relay-mode",
        TUIC_UDP_RELAY_MODES,
    )?
    .map(str::to_owned);
    let congestion_control = common::optional_enum_str(
        proxy,
        "congestion-controller",
        "congestion-controller",
        TUIC_CONGESTION_CONTROLS,
    )?
    .map(str::to_owned);
    let udp_over_stream = helpers::optional_bool(proxy, "udp-over-stream", "udp-over-stream")?;
    let tls_opts = common::parse_tls_fields(proxy, true, tag, warnings)?;

    Ok(IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::Tuic(TuicProxy {
            server: server.to_owned(),
            port,
            uuid: uuid.to_owned(),
            password,
            heartbeat_ms,
            zero_rtt_handshake,
            udp_relay_mode,
            congestion_control,
            udp_over_stream,
            tls: tls_opts,
        }),
        dial,
        auxiliary: false,
    })
}
