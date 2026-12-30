//! Clash parsers for `wireguard` (incl. `amnezia-wg-option`), `mieru`, `sudoku`, `shadowquic`, `trusttunnel`, and `masque`.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr as _;

use serde_json::{Map, Value};

use super::super::common;
use crate::formats;
use crate::ir::{
    self, AmneziaWgOptions, IrNode, IrProtocol, MasqueProxy, MieruProxy, NaiveNetwork, NaiveProxy,
    RangeOrInt, ShadowQuicProxy, SudokuHttpMask, SudokuProxy, TlsOptions, TrustTunnelProxy,
    WireGuardPeer, WireGuardProxy,
};
use crate::wire::base64_text;
use crate::wire::helpers::{self, FieldError};

const MIERU_MULTIPLEXING: &[&str] = &[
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
const MIERU_HANDSHAKE_MODES: &[&str] = &[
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

fn to_prefix(address: &str, bits: &str) -> String {
    if address.contains('/') {
        address.to_owned()
    } else {
        format!("{address}/{bits}")
    }
}

fn default_allowed_ips() -> Vec<String> {
    common::DEFAULT_ALLOWED_IPS
        .iter()
        .map(|entry| (*entry).to_owned())
        .collect()
}

fn parse_reserved(map: &Map<String, Value>, path: &str) -> Result<Option<Vec<u8>>, FieldError> {
    let Some(value) = map.get("reserved").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match value {
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let byte = helpers::parse_u32_exact(item, &format!("{path}.{idx}"))?;
                let narrowed = u8::try_from(byte).map_err(|_err| {
                    FieldError::field(&format!("{path}.{idx}"), "expected byte in 0..=255")
                })?;
                out.push(narrowed);
            }
            Ok(Some(out))
        }
        Value::String(encoded) => {
            let bytes = base64_text::decode_bytes(encoded, common::MAX_RESERVED_BASE64_BYTES)
                .map_err(|err| FieldError::field(path, format!("invalid base64: {err}")))?;
            Ok((!bytes.is_empty()).then_some(bytes))
        }
        _ => Err(FieldError::field(
            path,
            "expected array of bytes or base64 string",
        )),
    }
}

fn parse_wg_peer(
    obj: &Map<String, Value>,
    prefix: &str,
    public_key: &str,
) -> Result<WireGuardPeer, FieldError> {
    let key = |name: &str| {
        if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}.{name}")
        }
    };
    let server = helpers::optional_str(obj, "server", &key("server"))?.map(str::to_owned);
    let port = helpers::optional_u16_port(obj, "port", &key("port"))?;
    let preshared_key =
        helpers::optional_str(obj, "pre-shared-key", &key("pre-shared-key"))?.map(str::to_owned);
    let allowed_ips = helpers::optional_string_array(obj, "allowed-ips", &key("allowed-ips"))?
        .unwrap_or_else(default_allowed_ips);
    let keepalive_path = key("persistent-keepalive");
    let persistent_keepalive_interval =
        helpers::optional_u32(obj, "persistent-keepalive", &keepalive_path)?
            .map(|num| {
                u16::try_from(num).map_err(|_err| {
                    FieldError::field(&keepalive_path, "expected integer in 0..=65535")
                })
            })
            .transpose()?;
    let reserved = parse_reserved(obj, &key("reserved"))?;
    Ok(WireGuardPeer {
        server,
        port,
        public_key: public_key.to_owned(),
        preshared_key,
        allowed_ips,
        persistent_keepalive_interval,
        reserved,
    })
}

fn parse_wg_peers(proxy: &Map<String, Value>) -> Result<Vec<WireGuardPeer>, FieldError> {
    if let Some(raw_peers) = proxy.get("peers").filter(|v| !v.is_null()) {
        let arr = raw_peers
            .as_array()
            .ok_or_else(|| FieldError::field("peers", "expected array"))?;
        if !arr.is_empty() {
            let mut peers = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let path = format!("peers.{idx}");
                let obj = item
                    .as_object()
                    .ok_or_else(|| FieldError::field(&path, "expected object"))?;
                let public_key =
                    helpers::required_str(obj, "public-key", &format!("{path}.public-key"))?;
                peers.push(parse_wg_peer(obj, &path, public_key)?);
            }
            return Ok(peers);
        }
    }

    let Some(public_key) = helpers::optional_str(proxy, "public-key", "public-key")? else {
        return Ok(Vec::new());
    };
    Ok(vec![parse_wg_peer(proxy, "", public_key)?])
}

fn non_zero_u32(value: Option<u32>) -> Option<u32> {
    value.filter(|&num| num != 0)
}

fn non_empty_string(value: Option<&str>) -> Option<String> {
    value.filter(|s| !s.is_empty()).map(str::to_owned)
}

fn non_empty_range(value: Option<RangeOrInt>) -> Option<RangeOrInt> {
    match value? {
        RangeOrInt::Range(s) if !s.is_empty() => Some(RangeOrInt::Range(s)),
        RangeOrInt::Int(n) if n != 0 => Some(RangeOrInt::Int(n)),
        _ => None,
    }
}

fn parse_awg(opt: Option<&Map<String, Value>>) -> Result<Option<AmneziaWgOptions>, FieldError> {
    let Some(option) = opt else {
        return Ok(None);
    };
    let p = "amnezia-wg-option";
    let awg = AmneziaWgOptions {
        jc: non_zero_u32(helpers::optional_u32(option, "jc", &format!("{p}.jc"))?),
        jmin: non_zero_u32(helpers::optional_u32(option, "jmin", &format!("{p}.jmin"))?),
        jmax: non_zero_u32(helpers::optional_u32(option, "jmax", &format!("{p}.jmax"))?),
        s1: non_zero_u32(helpers::optional_u32(option, "s1", &format!("{p}.s1"))?),
        s2: non_zero_u32(helpers::optional_u32(option, "s2", &format!("{p}.s2"))?),
        s3: non_zero_u32(helpers::optional_u32(option, "s3", &format!("{p}.s3"))?),
        s4: non_zero_u32(helpers::optional_u32(option, "s4", &format!("{p}.s4"))?),
        h1: non_empty_range(common::optional_range_or_int(
            option,
            "h1",
            &format!("{p}.h1"),
        )?),
        h2: non_empty_range(common::optional_range_or_int(
            option,
            "h2",
            &format!("{p}.h2"),
        )?),
        h3: non_empty_range(common::optional_range_or_int(
            option,
            "h3",
            &format!("{p}.h3"),
        )?),
        h4: non_empty_range(common::optional_range_or_int(
            option,
            "h4",
            &format!("{p}.h4"),
        )?),
        i1: non_empty_string(helpers::optional_str(option, "i1", &format!("{p}.i1"))?),
        i2: non_empty_string(helpers::optional_str(option, "i2", &format!("{p}.i2"))?),
        i3: non_empty_string(helpers::optional_str(option, "i3", &format!("{p}.i3"))?),
        i4: non_empty_string(helpers::optional_str(option, "i4", &format!("{p}.i4"))?),
        i5: non_empty_string(helpers::optional_str(option, "i5", &format!("{p}.i5"))?),
        header_protection_key: non_empty_string(helpers::optional_str(
            option,
            "header-protection-key",
            &format!("{p}.header-protection-key"),
        )?),
        content_padding_addition: non_empty_range(common::optional_range_or_int(
            option,
            "content-padding-addition",
            &format!("{p}.content-padding-addition"),
        )?),
        rekey_after_time: non_empty_range(common::optional_range_or_int(
            option,
            "rekey-after-time",
            &format!("{p}.rekey-after-time"),
        )?),
        rekey_timeout: non_empty_range(common::optional_range_or_int(
            option,
            "rekey-timeout",
            &format!("{p}.rekey-timeout"),
        )?),
        reject_after_time: non_empty_range(common::optional_range_or_int(
            option,
            "reject-after-time",
            &format!("{p}.reject-after-time"),
        )?),
        keepalive_timeout: non_empty_range(common::optional_range_or_int(
            option,
            "keepalive-timeout",
            &format!("{p}.keepalive-timeout"),
        )?),
        max_handshake_attempts: non_empty_range(common::optional_range_or_int(
            option,
            "max-handshake-attempts",
            &format!("{p}.max-handshake-attempts"),
        )?),
        random_trailers: helpers::optional_bool(
            option,
            "random-trailers",
            &format!("{p}.random-trailers"),
        )?
        .filter(|&flag| flag),
        disable_cookies: helpers::optional_bool(
            option,
            "disable-cookies",
            &format!("{p}.disable-cookies"),
        )?
        .filter(|&flag| flag),
    };
    Ok((awg != AmneziaWgOptions::default()).then_some(awg))
}

pub(super) fn parse_wireguard(proxy: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let dial = common::parse_dial(proxy)?;
    let private_key = helpers::required_str(proxy, "private-key", "private-key")?;
    let ip = helpers::optional_str(proxy, "ip", "ip")?;
    let ipv6 = helpers::optional_str(proxy, "ipv6", "ipv6")?;
    let mtu = helpers::optional_u32(proxy, "mtu", "mtu")?;
    let awg_opt = helpers::optional_object(proxy, "amnezia-wg-option", "amnezia-wg-option")?;

    let mut address_cidr = Vec::new();
    if let Some(v4) = ip {
        address_cidr.push(to_prefix(v4, "32"));
    }
    if let Some(v6) = ipv6 {
        address_cidr.push(to_prefix(v6, "128"));
    }
    if address_cidr.is_empty() {
        return Err(FieldError::new(
            "WireGuard endpoint requires \"ip\" or \"ipv6\"",
        ));
    }

    let peers = parse_wg_peers(proxy)?;
    if peers.is_empty() {
        return Err(FieldError::new(
            "WireGuard endpoint requires \"public-key\" or \"peers\"",
        ));
    }
    let awg = parse_awg(awg_opt)?;

    Ok(IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::WireGuard(Box::new(WireGuardProxy {
            address_cidr,
            private_key: private_key.to_owned(),
            mtu,
            peers,
            awg,
        })),
        dial,
        auxiliary: false,
    })
}

pub(super) fn parse_mieru(proxy: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let server = helpers::required_str(proxy, "server", "server")?;
    let port = helpers::optional_u16_port(proxy, "port", "port")?;
    let port_range = match helpers::optional_str(proxy, "port-range", "port-range")? {
        Some(raw) => Some(common::parse_port_range(raw, "port-range")?),
        None => None,
    };
    if port.is_some() == port_range.is_some() {
        return Err(FieldError::new(
            "mieru requires exactly one of \"port\" or \"port-range\"",
        ));
    }
    let transport = helpers::required_str(proxy, "transport", "transport")?.to_ascii_uppercase();
    if transport != "TCP" && transport != "UDP" {
        return Err(FieldError::field(
            "transport",
            format!("expected TCP or UDP, got \"{transport}\""),
        ));
    }
    let username = common::required_min_len_str(proxy, "username", "username", 1)?;
    let password = common::required_min_len_str(proxy, "password", "password", 1)?;
    let multiplexing = helpers::optional_str(proxy, "multiplexing", "multiplexing")?
        .filter(|value| !value.is_empty());
    if let Some(mux) = multiplexing
        && !MIERU_MULTIPLEXING.contains(&mux.to_ascii_uppercase().as_str())
    {
        return Err(FieldError::field(
            "multiplexing",
            format!("unsupported mieru multiplexing \"{mux}\""),
        ));
    }
    let handshake_mode = helpers::optional_str(proxy, "handshake-mode", "handshake-mode")?
        .filter(|value| !value.is_empty());
    if let Some(mode) = handshake_mode
        && !MIERU_HANDSHAKE_MODES.contains(&mode.to_ascii_uppercase().as_str())
    {
        return Err(FieldError::field(
            "handshake-mode",
            format!("unsupported mieru handshake-mode \"{mode}\""),
        ));
    }
    let traffic_pattern =
        helpers::optional_str(proxy, "traffic-pattern", "traffic-pattern")?.map(str::to_owned);
    let dial = common::parse_dial(proxy)?;

    Ok(IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::Mieru(MieruProxy {
            server: server.to_owned(),
            port,
            port_range,
            transport,
            username: username.to_owned(),
            password: password.to_owned(),
            multiplexing: multiplexing.map(str::to_owned),
            handshake_mode: handshake_mode.map(str::to_owned),
            traffic_pattern,
        }),
        dial,
        auxiliary: false,
    })
}

fn parse_sudoku_http_mask(
    proxy: &Map<String, Value>,
    nested: Option<&Map<String, Value>>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<(Option<SudokuHttpMask>, Option<String>), FieldError> {
    let nested_disable = nested
        .map(|hm| helpers::optional_bool(hm, "disable", "httpmask.disable"))
        .transpose()?
        .flatten();
    let nested_mode = nested
        .map(|hm| common::optional_enum_str(hm, "mode", "httpmask.mode", SUDOKU_HTTP_MASK_MODES))
        .transpose()?
        .flatten();
    let nested_tls = nested
        .map(|hm| helpers::optional_bool(hm, "tls", "httpmask.tls"))
        .transpose()?
        .flatten();
    let nested_host = nested
        .map(|hm| helpers::optional_str(hm, "host", "httpmask.host"))
        .transpose()?
        .flatten();
    let nested_path_root = nested
        .map(|hm| helpers::optional_str(hm, "path-root", "httpmask.path-root"))
        .transpose()?
        .flatten();
    let nested_multiplex = nested
        .map(|hm| {
            common::optional_enum_str(
                hm,
                "multiplex",
                "httpmask.multiplex",
                SUDOKU_MULTIPLEX_MODES,
            )
        })
        .transpose()?
        .flatten();

    let flat_http_mask = helpers::optional_bool(proxy, "http-mask", "http-mask")?;
    let flat_mode = common::optional_enum_str(
        proxy,
        "http-mask-mode",
        "http-mask-mode",
        SUDOKU_HTTP_MASK_MODES,
    )?;
    let flat_tls = helpers::optional_bool(proxy, "http-mask-tls", "http-mask-tls")?;
    let flat_host = helpers::optional_str(proxy, "http-mask-host", "http-mask-host")?;
    let flat_path_root = helpers::optional_str(proxy, "path-root", "path-root")?;

    let mask_enabled = if nested.is_some() {
        nested_disable != Some(true)
    } else {
        flat_http_mask.unwrap_or(true)
    };
    let http_mask = if mask_enabled {
        let mode = nested_mode.or(flat_mode);
        let tls_enabled = if nested.is_some() {
            nested_tls == Some(true)
        } else {
            flat_tls == Some(true)
        };
        let host = if nested.is_some() {
            nested_host
        } else {
            flat_host
        };
        let path_root = nested_path_root
            .or(flat_path_root)
            .map(str::trim)
            .filter(|value| !value.is_empty());

        if mode.is_none()
            && host.is_none()
            && path_root.is_none()
            && !tls_enabled
            && flat_http_mask != Some(true)
            && nested.is_none()
        {
            None
        } else {
            let mask_tls = if tls_enabled {
                Some(common::parse_tls_fields(proxy, true, tag, warnings)?)
            } else {
                None
            };
            Some(SudokuHttpMask {
                enabled: true,
                mode: mode.map(str::to_owned),
                host: host.map(str::to_owned),
                path_root: path_root.map(str::to_owned),
                tls: mask_tls,
            })
        }
    } else {
        Some(SudokuHttpMask {
            enabled: false,
            ..SudokuHttpMask::default()
        })
    };

    Ok((http_mask, nested_multiplex.map(str::to_owned)))
}

pub(super) fn parse_sudoku(
    proxy: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let server = helpers::required_str(proxy, "server", "server")?;
    let port = helpers::required_u16_port(proxy, "port", "port")?;
    let dial = common::parse_dial(proxy)?;
    let key = common::required_min_len_str(proxy, "key", "key", 1)?;
    let aead_method =
        common::optional_enum_str(proxy, "aead-method", "aead-method", SUDOKU_AEAD_METHODS)?
            .map(str::to_owned);
    let padding_min = common::optional_u8_in_range(proxy, "padding-min", "padding-min", 0, 100)?;
    let padding_max = common::optional_u8_in_range(proxy, "padding-max", "padding-max", 0, 100)?;
    let table_type =
        common::optional_enum_str(proxy, "table-type", "table-type", SUDOKU_TABLE_TYPES)?
            .map(str::to_owned);
    let enable_pure_downlink =
        helpers::optional_bool(proxy, "enable-pure-downlink", "enable-pure-downlink")?;
    let custom_table =
        helpers::optional_str(proxy, "custom-table", "custom-table")?.map(str::to_owned);
    let custom_tables = helpers::optional_string_array(proxy, "custom-tables", "custom-tables")?
        .unwrap_or_default();
    let flat_multiplex =
        common::optional_enum_str(proxy, "multiplex", "multiplex", SUDOKU_MULTIPLEX_MODES)?;
    let flat_mask_multiplex = common::optional_enum_str(
        proxy,
        "http-mask-multiplex",
        "http-mask-multiplex",
        SUDOKU_MULTIPLEX_MODES,
    )?;
    let nested = helpers::optional_object(proxy, "httpmask", "httpmask")?;
    let (http_mask, nested_multiplex) = parse_sudoku_http_mask(proxy, nested, tag, warnings)?;
    let multiplex =
        nested_multiplex.or_else(|| flat_mask_multiplex.or(flat_multiplex).map(str::to_owned));

    Ok(IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::Sudoku(Box::new(SudokuProxy {
            server: server.to_owned(),
            port,
            key: key.to_owned(),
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
        dial,
        auxiliary: false,
    })
}

pub(super) fn parse_shadowquic(proxy: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let server = helpers::required_str(proxy, "server", "server")?;
    let port = helpers::required_u16_port(proxy, "port", "port")?;
    let dial = common::parse_dial(proxy)?;
    let username = common::required_min_len_str(proxy, "username", "username", 1)?;
    let password = common::required_min_len_str(proxy, "password", "password", 1)?;
    let server_name = helpers::optional_str(proxy, "sni", "sni")?.map(str::to_owned);
    let alpn = helpers::optional_string_array(proxy, "alpn", "alpn")?.unwrap_or_default();
    let congestion_control =
        match helpers::optional_str(proxy, "congestion-controller", "congestion-controller")? {
            None => None,
            Some("reno" | "new_reno") => Some("new_reno".to_owned()),
            Some("bbr") => Some("bbr".to_owned()),
            Some("cubic") => Some("cubic".to_owned()),
            Some(other) => {
                return Err(FieldError::field(
                    "congestion-controller",
                    format!("unsupported shadowquic congestion-controller \"{other}\""),
                ));
            }
        };
    let udp_over_stream = helpers::optional_bool(proxy, "udp-over-stream", "udp-over-stream")?;
    let zero_rtt_handshake = helpers::optional_bool(proxy, "zero-rtt", "zero-rtt")?;

    Ok(IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::ShadowQuic(ShadowQuicProxy {
            server: server.to_owned(),
            port,
            username: username.to_owned(),
            password: password.to_owned(),
            server_name,
            alpn,
            congestion_control,
            udp_over_stream,
            zero_rtt_handshake,
        }),
        dial,
        auxiliary: false,
    })
}

pub(super) fn parse_trusttunnel(
    proxy: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let server = helpers::required_str(proxy, "server", "server")?;
    let port = helpers::required_u16_port(proxy, "port", "port")?;
    let dial = common::parse_dial(proxy)?;
    let username = common::required_min_len_str(proxy, "username", "username", 1)?;
    let password = common::required_min_len_str(proxy, "password", "password", 1)?;
    let health_check = helpers::optional_bool(proxy, "health-check", "health-check")?;
    let quic = helpers::optional_bool(proxy, "quic", "quic")?;
    let quic_congestion_control =
        helpers::optional_str(proxy, "congestion-controller", "congestion-controller")?
            .map(str::to_owned);
    let tls_opts = common::parse_tls_fields(proxy, true, tag, warnings)?;

    Ok(IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::TrustTunnel(TrustTunnelProxy {
            server: server.to_owned(),
            port,
            username: username.to_owned(),
            password: password.to_owned(),
            health_check,
            quic,
            quic_congestion_control,
            tls: tls_opts,
        }),
        dial,
        auxiliary: false,
    })
}

fn strip_cidr(address: &str) -> &str {
    address.split_once('/').map_or(address, |(ip, _)| ip)
}

pub(super) fn parse_masque(proxy: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let raw_server = helpers::required_str(proxy, "server", "server")?;
    let bare_server = raw_server
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(raw_server);
    if Ipv4Addr::from_str(bare_server).is_err() && Ipv6Addr::from_str(bare_server).is_err() {
        return Err(FieldError::field(
            "server",
            "MASQUE \"server\" must be an IPv4 or IPv6 address",
        ));
    }
    let port = helpers::required_u16_port(proxy, "port", "port")?;
    let dial = common::parse_dial(proxy)?;
    let private_key = common::required_min_len_str(proxy, "private-key", "private-key", 1)?;
    let public_key = helpers::optional_str(proxy, "public-key", "public-key")?.map(str::to_owned);
    let ipv4 = match helpers::optional_str(proxy, "ip", "ip")? {
        Some(raw) => {
            let bare = strip_cidr(raw);
            if Ipv4Addr::from_str(bare).is_err() {
                return Err(FieldError::field(
                    "ip",
                    format!("invalid MASQUE IPv4 address \"{raw}\""),
                ));
            }
            Some(bare.to_owned())
        }
        None => None,
    };
    let ipv6 = match helpers::optional_str(proxy, "ipv6", "ipv6")? {
        Some(raw) => {
            let bare = strip_cidr(raw);
            if Ipv6Addr::from_str(bare).is_err() {
                return Err(FieldError::field(
                    "ipv6",
                    format!("invalid MASQUE IPv6 address \"{raw}\""),
                ));
            }
            Some(bare.to_owned())
        }
        None => None,
    };
    if ipv4.is_none() && ipv6.is_none() {
        return Err(FieldError::new("MASQUE requires \"ip\" or \"ipv6\""));
    }
    let network = match helpers::optional_str(proxy, "network", "network")? {
        None => None,
        Some(net @ ("h3" | "h2")) => Some(net.to_owned()),
        Some(other) => {
            return Err(FieldError::field(
                "network",
                format!("unsupported MASQUE network \"{other}\""),
            ));
        }
    };
    let uri = helpers::optional_str(proxy, "uri", "uri")?.map(str::to_owned);
    let server_name = helpers::optional_str(proxy, "sni", "sni")?.map(str::to_owned);
    let mtu = common::optional_positive_u32(proxy, "mtu", "mtu")?;
    let insecure =
        helpers::optional_bool(proxy, "skip-cert-verify", "skip-cert-verify")? == Some(true);

    Ok(IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::Masque(MasqueProxy {
            server: bare_server.to_owned(),
            port,
            private_key: private_key.to_owned(),
            public_key,
            ipv4,
            ipv6,
            uri,
            server_name,
            mtu,
            insecure,
            network,
        }),
        dial,
        auxiliary: false,
    })
}

fn parse_naive_tls(
    proxy: &Map<String, Value>,
    network: NaiveNetwork,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<TlsOptions, FieldError> {
    if helpers::optional_bool(proxy, "skip-cert-verify", "skip-cert-verify")? == Some(true) {
        return Err(FieldError::field(
            "skip-cert-verify",
            "naive does not support skip-cert-verify: true",
        ));
    }
    if network == NaiveNetwork::Http {
        for key in [
            "ca",
            "sni",
            "servername",
            "ech-opts",
            "fingerprint",
            "certificate",
            "private-key",
            "alpn",
            "client-fingerprint",
            "reality-opts",
        ] {
            if proxy.get(key).is_some_and(|v| !v.is_null()) {
                return Err(FieldError::field(
                    key,
                    "plaintext http naive proxy does not accept TLS options",
                ));
            }
        }
        return Ok(TlsOptions::default());
    }
    if proxy.get("fingerprint").is_some_and(|v| !v.is_null()) {
        return Err(FieldError::field(
            "fingerprint",
            "naive does not support certificate fingerprint pinning",
        ));
    }
    if proxy.get("certificate").is_some_and(|v| !v.is_null())
        || proxy.get("private-key").is_some_and(|v| !v.is_null())
    {
        return Err(FieldError::field(
            "certificate",
            "naive does not support mutual TLS client identity",
        ));
    }
    let mut parsed_tls = common::parse_tls_fields(proxy, true, tag, warnings)?;
    if let Some(ca) = helpers::optional_str(proxy, "ca", "ca")? {
        parsed_tls.ca_certificate_pem = ir::split_pem_lines(ca);
    }
    if let Some((path, reason)) = formats::check_naive_tls_constraints(&parsed_tls, false) {
        return Err(FieldError::field(path, reason));
    }
    Ok(parsed_tls)
}

pub(super) fn parse_naive(
    proxy: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let server = helpers::required_str(proxy, "server", "server")?.to_owned();
    let port = helpers::required_u16_port(proxy, "port", "port")?;
    let dial = common::parse_dial(proxy)?;
    let username = helpers::optional_str(proxy, "username", "username")?.map(str::to_owned);
    let password = helpers::optional_str(proxy, "password", "password")?.map(str::to_owned);
    let protocol_raw = helpers::optional_str(proxy, "protocol", "protocol")?
        .or(helpers::optional_str(proxy, "proto", "proto")?)
        .unwrap_or("https");
    let network = match protocol_raw.to_ascii_lowercase().as_str() {
        "https" => NaiveNetwork::Https,
        "quic" => NaiveNetwork::Quic,
        "http" => NaiveNetwork::Http,
        other => {
            return Err(FieldError::field(
                "protocol",
                format!("unsupported naive protocol \"{other}\""),
            ));
        }
    };
    let tls = parse_naive_tls(proxy, network, tag, warnings)?;

    let insecure_concurrency =
        helpers::optional_u32(proxy, "insecure-concurrency", "insecure-concurrency")?;
    let extra_headers = match proxy.get("extra-headers").filter(|v| !v.is_null()) {
        None => Vec::new(),
        Some(Value::String(raw)) => formats::parse_naive_header_lines(raw)
            .map_err(|msg| FieldError::field("extra-headers", msg))?,
        Some(Value::Object(map)) => formats::parse_naive_header_map(map, "extra-headers")?,
        Some(_) => {
            return Err(FieldError::field(
                "extra-headers",
                "expected string or mapping",
            ));
        }
    };
    let idle_timeout_secs = helpers::optional_u32(proxy, "idle-timeout", "idle-timeout")?;
    let tunnel_timeout_secs = helpers::optional_u32(proxy, "tunnel-timeout", "tunnel-timeout")?;
    let quic_congestion_control =
        helpers::optional_str(proxy, "congestion-controller", "congestion-controller")?
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
    let udp_over_tcp = common::parse_udp_over_tcp(proxy)?;

    Ok(IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::Naive(NaiveProxy {
            server,
            port,
            username,
            password,
            network,
            insecure_concurrency,
            extra_headers,
            udp_over_tcp,
            quic_congestion_control,
            stream_receive_window: None,
            quic_session_receive_window: None,
            idle_timeout_secs,
            tunnel_timeout_secs,
            tls,
        }),
        dial,
        auxiliary: false,
    })
}
