//! Bidirectional Hiddify-only outbound converters (`mieru`, `sudoku`, `shadowquic`,
//! `trusttunnel`, `masque`).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr as _;

use serde_json::{Map, Value};

use crate::formats::EmitOptions;
use crate::formats::singbox_common::{
    self as sb_common, dial, protocols as common_protocols, tls as sb_tls,
};
use crate::ir::{
    IrNode, IrProtocol, MasqueProxy, MieruProxy, PortRange, ShadowQuicProxy, SudokuHttpMask,
    SudokuProxy, TrustTunnelProxy,
};
use crate::wire::helpers::{self, FieldError};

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

const SUDOKU_AEAD_METHODS: &[&str] = &["chacha20-poly1305", "aes-128-gcm", "none"];
const SUDOKU_TABLE_TYPES: &[&str] = &[
    "prefer_ascii",
    "prefer_entropy",
    "up_ascii_down_entropy",
    "up_entropy_down_ascii",
];
const SUDOKU_HTTP_MASK_MODES: &[&str] = &["legacy", "stream", "poll", "auto", "ws"];
const SUDOKU_MULTIPLEX_MODES: &[&str] = &["off", "auto", "on"];

pub(super) fn parse_ext_outbound(
    outbound_type: &str,
    obj: &Map<String, Value>,
) -> Result<IrNode, FieldError> {
    let tag = helpers::required_str(obj, "tag", "tag")?;
    match outbound_type {
        "mieru" => parse_mieru(tag, obj),
        "sudoku" => parse_sudoku(tag, obj),
        "shadowquic" => parse_shadowquic(tag, obj),
        "trusttunnel" => parse_trusttunnel(tag, obj),
        "masque" => parse_masque(tag, obj),
        other => Err(FieldError::new(format!(
            "hiddify does not support outbound type \"{other}\""
        ))),
    }
}

pub(super) fn emit_ext_outbound(
    node: &IrNode,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    match &node.protocol {
        IrProtocol::Mieru(p) => emit_mieru(node, p, options),
        IrProtocol::Sudoku(p) => emit_sudoku(node, p, options),
        IrProtocol::ShadowQuic(p) => emit_shadowquic(node, p, options),
        IrProtocol::TrustTunnel(p) => emit_trusttunnel(node, p, options),
        IrProtocol::Masque(p) => emit_masque(node, p, options),
        other => Err(FieldError::new(format!(
            "hiddify extension emitter called for \"{}\"",
            other.protocol_name()
        ))),
    }
}

fn validate_mieru_fields(
    transport: &str,
    port: Option<u16>,
    port_range: bool,
    multiplexing: Option<&str>,
    handshake_mode: Option<&str>,
) -> Result<String, FieldError> {
    if port.is_some() == port_range {
        return Err(FieldError::new(
            "mieru requires exactly one of \"port\" or \"portRange\"",
        ));
    }
    let upper = transport.to_ascii_uppercase();
    if upper != "TCP" && upper != "UDP" {
        return Err(FieldError::new(format!(
            "mieru transport must be TCP or UDP, got \"{transport}\""
        )));
    }
    if let Some(mux) = multiplexing.filter(|s| !s.is_empty())
        && !ACCEPTED_MULTIPLEXING.contains(&mux.to_ascii_uppercase().as_str())
    {
        return Err(FieldError::new(format!(
            "Hiddify sing-box does not support mieru multiplexing \"{mux}\""
        )));
    }
    if let Some(mode) = handshake_mode.filter(|s| !s.is_empty())
        && !ACCEPTED_HANDSHAKE_MODES.contains(&mode.to_ascii_uppercase().as_str())
    {
        return Err(FieldError::new(format!(
            "Hiddify sing-box does not support mieru handshake-mode \"{mode}\""
        )));
    }
    Ok(upper)
}

fn parse_mieru(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let username = sb_common::required_non_empty_str(obj, "username", "username")?.to_owned();
    let password = sb_common::required_non_empty_str(obj, "password", "password")?.to_owned();
    let bindings = obj
        .get("portBindings")
        .and_then(Value::as_array)
        .ok_or_else(|| FieldError::field("portBindings", "expected array"))?;
    if bindings.len() != 1 {
        return Err(FieldError::field(
            "portBindings",
            "expected exactly one port binding",
        ));
    }
    let binding = bindings[0]
        .as_object()
        .ok_or_else(|| FieldError::field("portBindings.0", "expected object"))?;
    let raw_protocol = helpers::required_str(binding, "protocol", "portBindings.0.protocol")?;
    let port = helpers::optional_u16_port(binding, "port", "portBindings.0.port")?;
    let port_range = helpers::optional_str(binding, "portRange", "portBindings.0.portRange")?
        .map(|raw| sb_common::parse_port_range_dash(raw, "portBindings.0.portRange"))
        .transpose()?;
    let multiplexing = helpers::optional_str(obj, "multiplexing", "multiplexing")?
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let handshake_mode = helpers::optional_str(obj, "handshake_mode", "handshake_mode")?
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let transport = validate_mieru_fields(
        raw_protocol,
        port,
        port_range.is_some(),
        multiplexing.as_deref(),
        handshake_mode.as_deref(),
    )?;
    let dial_opts = dial::parse_dial_fields(obj, true)?;

    Ok(IrNode {
        tag: tag.to_owned(),
        protocol: IrProtocol::Mieru(MieruProxy {
            server,
            port,
            port_range,
            transport,
            username,
            password,
            multiplexing,
            handshake_mode,
            traffic_pattern: None,
        }),
        dial: dial_opts,
        auxiliary: false,
    })
}

fn emit_mieru(
    node: &IrNode,
    proxy: &MieruProxy,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    if proxy.username.is_empty() || proxy.password.is_empty() {
        return Err(FieldError::new(
            "mieru requires non-empty username and password",
        ));
    }
    let protocol = validate_mieru_fields(
        &proxy.transport,
        proxy.port,
        proxy.port_range.is_some(),
        proxy.multiplexing.as_deref(),
        proxy.handshake_mode.as_deref(),
    )?;

    let mut binding = Map::new();
    binding.insert("protocol".to_owned(), Value::String(protocol));
    helpers::insert_if_some(
        &mut binding,
        "port",
        proxy.port.map(|v| Value::Number(v.into())),
    );
    sb_common::insert_str(
        &mut binding,
        "portRange",
        proxy.port_range.map(PortRange::format_dash).as_deref(),
    );

    let mut out = common_protocols::base_header("mieru", &node.tag);
    out.insert("server".to_owned(), Value::String(proxy.server.clone()));
    dial::emit_dial_fields(&mut out, &node.dial, options, true, true);
    out.insert(
        "portBindings".to_owned(),
        Value::Array(vec![Value::Object(binding)]),
    );
    out.insert("username".to_owned(), Value::String(proxy.username.clone()));
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));
    sb_common::insert_str(
        &mut out,
        "multiplexing",
        proxy.multiplexing.as_deref().filter(|s| !s.is_empty()),
    );
    sb_common::insert_str(
        &mut out,
        "handshake_mode",
        proxy.handshake_mode.as_deref().filter(|s| !s.is_empty()),
    );
    Ok(out)
}

fn optional_padding_u8(map: &Map<String, Value>, key: &str) -> Result<Option<u8>, FieldError> {
    let Some(val) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let num = helpers::parse_u64_exact(val)
        .filter(|&n| n <= 100)
        .and_then(|n| u8::try_from(n).ok())
        .ok_or_else(|| FieldError::field(key, "expected integer between 0 and 100"))?;
    Ok(Some(num))
}

fn validate_sudoku_enum(
    value: Option<&str>,
    allowed: &[&str],
    field: &str,
) -> Result<(), FieldError> {
    if let Some(v) = value
        && !allowed.contains(&v)
    {
        return Err(FieldError::field(
            field,
            format!("unsupported value \"{v}\""),
        ));
    }
    Ok(())
}

fn parse_sudoku(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let key = sb_common::required_non_empty_str(obj, "key", "key")?.to_owned();
    let aead_method =
        sb_common::optional_enum_str(obj, "aead_method", "aead_method", SUDOKU_AEAD_METHODS)?
            .map(str::to_owned);
    let padding_min = optional_padding_u8(obj, "padding_min")?;
    let padding_max = optional_padding_u8(obj, "padding_max")?;
    let table_type =
        sb_common::optional_enum_str(obj, "table_type", "table_type", SUDOKU_TABLE_TYPES)?
            .map(str::to_owned);
    let enable_pure_downlink =
        helpers::optional_bool(obj, "enable_pure_downlink", "enable_pure_downlink")?;
    let custom_table =
        helpers::optional_str(obj, "custom_table", "custom_table")?.map(str::to_owned);
    let custom_tables =
        helpers::optional_string_array(obj, "custom_tables", "custom_tables")?.unwrap_or_default();
    let multiplex =
        sb_common::optional_enum_str(obj, "multiplex", "multiplex", SUDOKU_MULTIPLEX_MODES)?
            .map(str::to_owned);

    let http_mask = if let Some(hm_obj) = helpers::optional_object(obj, "http_mask", "http_mask")? {
        let enabled =
            helpers::optional_bool(hm_obj, "enabled", "http_mask.enabled")?.unwrap_or(true);
        if enabled {
            let mode = sb_common::optional_enum_str(
                hm_obj,
                "mode",
                "http_mask.mode",
                SUDOKU_HTTP_MASK_MODES,
            )?
            .map(str::to_owned);
            let host = helpers::optional_str(hm_obj, "host", "http_mask.host")?.map(str::to_owned);
            let path_root = helpers::optional_str(hm_obj, "path_root", "http_mask.path_root")?
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let tls = sb_tls::parse_tls_opt(hm_obj, "tls", "http_mask.tls")?;
            Some(SudokuHttpMask {
                enabled: true,
                mode,
                host,
                path_root,
                tls,
            })
        } else {
            Some(SudokuHttpMask {
                enabled: false,
                ..SudokuHttpMask::default()
            })
        }
    } else {
        None
    };

    let dial_opts = dial::parse_dial_fields(obj, false)?;
    Ok(IrNode {
        tag: tag.to_owned(),
        protocol: IrProtocol::Sudoku(Box::new(SudokuProxy {
            server,
            port,
            key,
            aead_method,
            padding_min,
            padding_max,
            table_type,
            enable_pure_downlink,
            custom_table,
            custom_tables,
            multiplex,
            http_mask,
            tls: None,
        })),
        dial: dial_opts,
        auxiliary: false,
    })
}

fn emit_sudoku(
    node: &IrNode,
    proxy: &SudokuProxy,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    if proxy.key.is_empty() {
        return Err(FieldError::new("sudoku requires non-empty key"));
    }
    validate_sudoku_enum(
        proxy.aead_method.as_deref(),
        SUDOKU_AEAD_METHODS,
        "aead_method",
    )?;
    validate_sudoku_enum(
        proxy.table_type.as_deref(),
        SUDOKU_TABLE_TYPES,
        "table_type",
    )?;
    validate_sudoku_enum(
        proxy.multiplex.as_deref(),
        SUDOKU_MULTIPLEX_MODES,
        "multiplex",
    )?;
    if proxy.padding_min.is_some_and(|p| p > 100) || proxy.padding_max.is_some_and(|p| p > 100) {
        return Err(FieldError::new("sudoku padding must be between 0 and 100"));
    }

    let mut out = common_protocols::server_header("sudoku", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, false);
    out.insert("key".to_owned(), Value::String(proxy.key.clone()));
    sb_common::insert_str(&mut out, "aead_method", proxy.aead_method.as_deref());
    helpers::insert_if_some(
        &mut out,
        "padding_min",
        proxy.padding_min.map(|v| Value::Number(v.into())),
    );
    helpers::insert_if_some(
        &mut out,
        "padding_max",
        proxy.padding_max.map(|v| Value::Number(v.into())),
    );
    sb_common::insert_str(&mut out, "table_type", proxy.table_type.as_deref());
    sb_common::insert_bool(&mut out, "enable_pure_downlink", proxy.enable_pure_downlink);
    sb_common::insert_str(&mut out, "custom_table", proxy.custom_table.as_deref());
    sb_common::insert_string_array(&mut out, "custom_tables", &proxy.custom_tables);
    sb_common::insert_str(&mut out, "multiplex", proxy.multiplex.as_deref());

    if let Some(hm) = &proxy.http_mask {
        let mut mask = Map::new();
        if hm.enabled {
            validate_sudoku_enum(hm.mode.as_deref(), SUDOKU_HTTP_MASK_MODES, "http_mask.mode")?;
            mask.insert("enabled".to_owned(), Value::Bool(true));
            sb_common::insert_str(&mut mask, "mode", hm.mode.as_deref());
            sb_common::insert_str(&mut mask, "host", hm.host.as_deref());
            sb_common::insert_str(
                &mut mask,
                "path_root",
                hm.path_root
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            );
            if let Some(tls) = &hm.tls
                && tls.enabled
            {
                mask.insert("tls".to_owned(), sb_tls::emit_tls(tls));
            }
        } else {
            // Omitting `http_mask` leaves the legacy mask enabled in Hiddify sing-box.
            mask.insert("enabled".to_owned(), Value::Bool(false));
        }
        out.insert("http_mask".to_owned(), Value::Object(mask));
    }

    Ok(out)
}

fn map_shadowquic_cc(value: Option<&str>) -> Result<Option<&'static str>, FieldError> {
    let Some(cc) = value else {
        return Ok(None);
    };
    match cc {
        "reno" | "new_reno" => Ok(Some("new_reno")),
        "bbr" => Ok(Some("bbr")),
        "cubic" => Ok(Some("cubic")),
        other => Err(FieldError::new(format!(
            "Hiddify sing-box does not support shadowquic congestion_control \"{other}\""
        ))),
    }
}

fn parse_shadowquic(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let username = sb_common::required_non_empty_str(obj, "username", "username")?.to_owned();
    let password = sb_common::required_non_empty_str(obj, "password", "password")?.to_owned();
    let server_name = helpers::optional_str(obj, "server_name", "server_name")?.map(str::to_owned);
    let alpn = helpers::optional_string_array(obj, "alpn", "alpn")?.unwrap_or_default();
    let congestion_control = map_shadowquic_cc(helpers::optional_str(
        obj,
        "congestion_control",
        "congestion_control",
    )?)?
    .map(str::to_owned);
    let udp_over_stream = helpers::optional_bool(obj, "udp_over_stream", "udp_over_stream")?;
    let zero_rtt_handshake =
        helpers::optional_bool(obj, "zero_rtt_handshake", "zero_rtt_handshake")?;
    let dial_opts = dial::parse_dial_fields(obj, true)?;

    Ok(IrNode {
        tag: tag.to_owned(),
        protocol: IrProtocol::ShadowQuic(ShadowQuicProxy {
            server,
            port,
            username,
            password,
            server_name,
            alpn,
            congestion_control,
            udp_over_stream,
            zero_rtt_handshake,
        }),
        dial: dial_opts,
        auxiliary: false,
    })
}

fn emit_shadowquic(
    node: &IrNode,
    proxy: &ShadowQuicProxy,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    if proxy.username.is_empty() || proxy.password.is_empty() {
        return Err(FieldError::new(
            "shadowquic requires non-empty username and password",
        ));
    }
    let congestion_control = map_shadowquic_cc(proxy.congestion_control.as_deref())?;
    let mut out =
        common_protocols::server_header("shadowquic", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, true);
    out.insert("username".to_owned(), Value::String(proxy.username.clone()));
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));
    sb_common::insert_str(&mut out, "server_name", proxy.server_name.as_deref());
    sb_common::insert_string_array(&mut out, "alpn", &proxy.alpn);
    sb_common::insert_str(&mut out, "congestion_control", congestion_control);
    sb_common::insert_true(&mut out, "udp_over_stream", proxy.udp_over_stream);
    sb_common::insert_true(&mut out, "zero_rtt_handshake", proxy.zero_rtt_handshake);
    Ok(out)
}

fn parse_trusttunnel(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(obj, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(obj, "server_port", "server_port")?;
    let username = sb_common::required_non_empty_str(obj, "username", "username")?.to_owned();
    let password = sb_common::required_non_empty_str(obj, "password", "password")?.to_owned();
    let health_check = helpers::optional_bool(obj, "health_check", "health_check")?;
    let quic = helpers::optional_bool(obj, "quic", "quic")?;
    let quic_congestion_control =
        helpers::optional_str(obj, "quic_congestion_control", "quic_congestion_control")?
            .map(str::to_owned);
    let tls = sb_tls::parse_tls_opt(obj, "tls", "tls")?.unwrap_or_default();
    let dial_opts = dial::parse_dial_fields(obj, false)?;

    Ok(IrNode {
        tag: tag.to_owned(),
        protocol: IrProtocol::TrustTunnel(TrustTunnelProxy {
            server,
            port,
            username,
            password,
            health_check,
            quic,
            quic_congestion_control,
            tls,
        }),
        dial: dial_opts,
        auxiliary: false,
    })
}

fn emit_trusttunnel(
    node: &IrNode,
    proxy: &TrustTunnelProxy,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    if proxy.username.is_empty() || proxy.password.is_empty() {
        return Err(FieldError::new(
            "trusttunnel requires non-empty username and password",
        ));
    }
    let mut out =
        common_protocols::server_header("trusttunnel", &node.tag, &proxy.server, proxy.port);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, false);
    out.insert("username".to_owned(), Value::String(proxy.username.clone()));
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));
    sb_common::insert_true(&mut out, "health_check", proxy.health_check);
    sb_common::insert_true(&mut out, "quic", proxy.quic);
    sb_common::insert_str(
        &mut out,
        "quic_congestion_control",
        proxy.quic_congestion_control.as_deref(),
    );
    out.insert("tls".to_owned(), sb_tls::emit_tls(&proxy.tls));
    Ok(out)
}

fn strip_cidr(address: &str) -> &str {
    address.split_once('/').map_or(address, |(ip, _)| ip)
}

fn validate_tunnel_addresses<'a>(
    ip: Option<&'a str>,
    ipv6: Option<&'a str>,
) -> Result<(Option<&'a str>, Option<&'a str>), FieldError> {
    let parsed_v4 = match ip {
        Some(raw) => {
            let bare = strip_cidr(raw);
            if Ipv4Addr::from_str(bare).is_err() {
                return Err(FieldError::new(format!(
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
                return Err(FieldError::new(format!(
                    "invalid MASQUE IPv6 address \"{raw}\""
                )));
            }
            Some(bare)
        }
        None => None,
    };
    if parsed_v4.is_none() && parsed_v6.is_none() {
        return Err(FieldError::new("MASQUE requires \"ipv4\" or \"ipv6\""));
    }
    Ok((parsed_v4, parsed_v6))
}

fn parse_masque_endpoint(raw: &str, path: &str) -> Result<(String, u16), FieldError> {
    let addr = SocketAddr::from_str(raw)
        .map_err(|_| FieldError::field(path, format!("invalid IP:port endpoint \"{raw}\"")))?;
    if addr.port() == 0 {
        return Err(FieldError::field(
            path,
            "endpoint port must be in 1..=65535",
        ));
    }
    Ok((addr.ip().to_string(), addr.port()))
}

fn format_masque_server_endpoint(server: &str, port: u16) -> Result<(bool, String), FieldError> {
    let bare = server
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(server);
    if Ipv4Addr::from_str(bare).is_ok() {
        return Ok((false, format!("{bare}:{port}")));
    }
    if Ipv6Addr::from_str(bare).is_ok() {
        return Ok((true, format!("[{bare}]:{port}")));
    }
    Err(FieldError::new(
        "Hiddify sing-box requires an IP address for MASQUE \"server\"",
    ))
}

fn parse_masque(tag: &str, obj: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let vhttp = sb_common::optional_enum_str(obj, "vhttp", "vhttp", &["h2", "h3"])?.unwrap_or("h3");
    let use_ipv6 = helpers::optional_bool(obj, "use_ipv6", "use_ipv6")? == Some(true);
    let device = helpers::optional_object(obj, "device", "device")?
        .ok_or_else(|| FieldError::field("device", "missing required object"))?;
    let private_key =
        sb_common::required_non_empty_str(device, "private_key", "device.private_key")?.to_owned();
    let public_key =
        helpers::optional_str(device, "endpoint_public_key", "device.endpoint_public_key")?
            .map(str::to_owned);
    let raw_ipv4 = helpers::optional_str(device, "ipv4", "device.ipv4")?;
    let raw_ipv6 = helpers::optional_str(device, "ipv6", "device.ipv6")?;
    let (ipv4, ipv6) = validate_tunnel_addresses(raw_ipv4, raw_ipv6)?;

    let ep_v4 = helpers::optional_str(device, "endpoint_v4", "device.endpoint_v4")?;
    let ep_v6 = helpers::optional_str(device, "endpoint_v6", "device.endpoint_v6")?;
    let ep_h2_v4 = helpers::optional_str(device, "endpoint_h2_v4", "device.endpoint_h2_v4")?;
    let ep_h2_v6 = helpers::optional_str(device, "endpoint_h2_v6", "device.endpoint_h2_v6")?;

    let (endpoint_str, endpoint_path) = if vhttp == "h2" {
        if use_ipv6 {
            ep_h2_v6
                .map(|s| (s, "device.endpoint_h2_v6"))
                .or_else(|| ep_v6.map(|s| (s, "device.endpoint_v6")))
                .or_else(|| ep_h2_v4.map(|s| (s, "device.endpoint_h2_v4")))
                .or_else(|| ep_v4.map(|s| (s, "device.endpoint_v4")))
        } else {
            ep_h2_v4
                .map(|s| (s, "device.endpoint_h2_v4"))
                .or_else(|| ep_v4.map(|s| (s, "device.endpoint_v4")))
                .or_else(|| ep_h2_v6.map(|s| (s, "device.endpoint_h2_v6")))
                .or_else(|| ep_v6.map(|s| (s, "device.endpoint_v6")))
        }
    } else if use_ipv6 {
        ep_v6
            .map(|s| (s, "device.endpoint_v6"))
            .or_else(|| ep_v4.map(|s| (s, "device.endpoint_v4")))
    } else {
        ep_v4
            .map(|s| (s, "device.endpoint_v4"))
            .or_else(|| ep_v6.map(|s| (s, "device.endpoint_v6")))
    }
    .ok_or_else(|| FieldError::field("device", "missing endpoint_v4/endpoint_v6"))?;

    let (server, port) = parse_masque_endpoint(endpoint_str, endpoint_path)?;
    let server_name = helpers::optional_str(obj, "server_name", "server_name")?.map(str::to_owned);
    let mtu = helpers::optional_u32(obj, "mtu", "mtu")?;
    if mtu == Some(0) {
        return Err(FieldError::field("mtu", "expected positive integer"));
    }
    let insecure = helpers::optional_object(obj, "tls", "tls")?
        .map(|tls_obj| helpers::optional_bool(tls_obj, "insecure", "tls.insecure"))
        .transpose()?
        .flatten()
        .unwrap_or(false);
    let dial_opts = dial::parse_dial_fields(obj, false)?;

    Ok(IrNode {
        tag: tag.to_owned(),
        protocol: IrProtocol::Masque(MasqueProxy {
            server,
            port,
            private_key,
            public_key,
            ipv4: ipv4.map(str::to_owned),
            ipv6: ipv6.map(str::to_owned),
            uri: None,
            server_name,
            mtu,
            insecure,
            network: Some(vhttp.to_owned()),
        }),
        dial: dial_opts,
        auxiliary: false,
    })
}

fn emit_masque(
    node: &IrNode,
    proxy: &MasqueProxy,
    options: &EmitOptions,
) -> Result<Map<String, Value>, FieldError> {
    if proxy.private_key.is_empty() {
        return Err(FieldError::new("masque requires non-empty private_key"));
    }
    if proxy.mtu == Some(0) {
        return Err(FieldError::field("mtu", "expected positive integer"));
    }
    if let Some(net) = proxy.network.as_deref()
        && net != "h2"
        && net != "h3"
    {
        return Err(FieldError::new(format!(
            "Hiddify sing-box does not support MASQUE network \"{net}\""
        )));
    }
    let (ipv4_addr, ipv6_addr) =
        validate_tunnel_addresses(proxy.ipv4.as_deref(), proxy.ipv6.as_deref())?;
    let (is_ipv6, endpoint) = format_masque_server_endpoint(&proxy.server, proxy.port)?;
    let vhttp = if proxy.network.as_deref() == Some("h2") {
        "h2"
    } else {
        "h3"
    };

    let mut device = Map::new();
    device.insert(
        "private_key".to_owned(),
        Value::String(proxy.private_key.clone()),
    );
    sb_common::insert_str(
        &mut device,
        "endpoint_public_key",
        proxy.public_key.as_deref(),
    );
    sb_common::insert_str(&mut device, "ipv4", ipv4_addr);
    sb_common::insert_str(&mut device, "ipv6", ipv6_addr);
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

    let mut out = common_protocols::base_header("masque", &node.tag);
    dial::emit_dial_fields(&mut out, &node.dial, options, true, false);
    out.insert("vhttp".to_owned(), Value::String(vhttp.to_owned()));
    if is_ipv6 {
        out.insert("use_ipv6".to_owned(), Value::Bool(true));
    }
    sb_common::insert_str(&mut out, "server_name", proxy.server_name.as_deref());
    helpers::insert_if_some(&mut out, "mtu", proxy.mtu.map(|v| Value::Number(v.into())));
    if proxy.insecure {
        let mut tls = Map::new();
        tls.insert("insecure".to_owned(), Value::Bool(true));
        out.insert("tls".to_owned(), Value::Object(tls));
    }
    out.insert("device".to_owned(), Value::Object(device));
    Ok(out)
}
