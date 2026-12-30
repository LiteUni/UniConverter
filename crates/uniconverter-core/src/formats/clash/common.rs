//! Shared Clash / mihomo field tables, duration, TLS, dial, mux, and transport helpers.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{Map, Number, Value};

use crate::ir::{
    self, BrutalSpeed, ClientTlsIdentity, DialOptions, EchOptions, IpStrategy, MkcpHeader,
    MultiplexOptions, MuxProtocol, PortRange, RangeOrInt, RealityOptions, TlsOptions, UdpOverTcp,
};
use crate::wire::helpers::{self, FieldError};

pub(super) const IP_VERSIONS: &[&str] = &["dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"];
pub(super) const DEFAULT_ALLOWED_IPS: &[&str] = &["0.0.0.0/0", "::/0"];
pub(super) const MAX_SERVER_PORTS: usize = 1024;
pub(super) const MAX_RESERVED_BASE64_BYTES: usize = 64;

pub(super) fn optional_enum_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
    allowed: &[&str],
) -> Result<Option<&'a str>, FieldError> {
    let Some(value) = helpers::optional_str(map, key, path)? else {
        return Ok(None);
    };
    if allowed.contains(&value) {
        Ok(Some(value))
    } else {
        Err(FieldError::field(
            path,
            format!("unsupported value \"{value}\""),
        ))
    }
}

pub(super) fn required_enum_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
    allowed: &[&str],
) -> Result<&'a str, FieldError> {
    optional_enum_str(map, key, path, allowed)?
        .ok_or_else(|| FieldError::field(path, "missing required string"))
}

pub(super) fn required_min_len_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
    min_len: usize,
) -> Result<&'a str, FieldError> {
    let value = helpers::required_str(map, key, path)?;
    if value.chars().count() < min_len {
        return Err(FieldError::field(
            path,
            format!("string must have length >= {min_len}"),
        ));
    }
    Ok(value)
}

pub(super) fn optional_positive_u32(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<u32>, FieldError> {
    let Some(value) = helpers::optional_u32(map, key, path)? else {
        return Ok(None);
    };
    if value > 0 {
        Ok(Some(value))
    } else {
        Err(FieldError::field(path, "expected positive integer"))
    }
}

pub(super) fn optional_u8_in_range(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
    min: u8,
    max: u8,
) -> Result<Option<u8>, FieldError> {
    let Some(value) = helpers::optional_u32(map, key, path)? else {
        return Ok(None);
    };
    let narrowed = u8::try_from(value)
        .ok()
        .filter(|num| (min..=max).contains(num))
        .ok_or_else(|| FieldError::field(path, format!("expected integer in {min}..={max}")))?;
    Ok(Some(narrowed))
}

pub(super) fn coerce_optional_u32(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<u32>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let parsed = match value {
        Value::Number(_) => helpers::parse_u32_exact(value, path)?,
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                0
            } else {
                trimmed
                    .parse::<u32>()
                    .map_err(|_err| FieldError::field(path, "expected u32 integer"))?
            }
        }
        _ => return Err(FieldError::field(path, "expected u32 integer")),
    };
    Ok(Some(parsed))
}

pub(super) fn coerce_required_u32(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<u32, FieldError> {
    coerce_optional_u32(map, key, path)?
        .ok_or_else(|| FieldError::field(path, "missing required u32 integer"))
}

pub(super) fn coerce_optional_u8(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<u8>, FieldError> {
    let Some(num) = coerce_optional_u32(map, key, path)? else {
        return Ok(None);
    };
    u8::try_from(num)
        .map(Some)
        .map_err(|_err| FieldError::field(path, "expected u8 integer"))
}

pub(super) fn optional_range_or_int(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<RangeOrInt>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match value {
        Value::Number(_) => helpers::parse_u64_exact(value)
            .map(|num| Some(RangeOrInt::Int(num)))
            .ok_or_else(|| FieldError::field(path, "expected non-negative integer or string")),
        Value::String(text) => {
            // `CLASH_RANGE_SHAPE` preserves unquoted YAML numbers as strings; normalize canonical
            // decimal integers so YAML and JSON round-trip identically into `RangeOrInt::Int`.
            let is_canonical_uint = text == "0"
                || (text
                    .as_bytes()
                    .first()
                    .is_some_and(|b| matches!(b, b'1'..=b'9'))
                    && text.bytes().all(|b| b.is_ascii_digit()));
            if is_canonical_uint && let Ok(num) = text.parse::<u64>() {
                Ok(Some(RangeOrInt::Int(num)))
            } else {
                Ok(Some(RangeOrInt::Range(text.clone())))
            }
        }
        _ => Err(FieldError::field(path, "expected string or number")),
    }
}

pub(super) fn range_or_int_to_value(value: &RangeOrInt) -> Value {
    match value {
        RangeOrInt::Int(num) => Value::Number(Number::from(*num)),
        RangeOrInt::Range(text) => Value::String(text.clone()),
    }
}

pub(super) fn optional_duration_secs(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
    omit_zero: bool,
) -> Result<Option<Duration>, FieldError> {
    let Some(value) = helpers::optional_number(map, key, path)? else {
        return Ok(None);
    };
    let secs = value
        .as_f64()
        .filter(|num| num.is_finite() && *num >= 0.0)
        .ok_or_else(|| FieldError::field(path, "expected non-negative duration in seconds"))?;
    if omit_zero && secs == 0.0 {
        return Ok(None);
    }
    Duration::try_from_secs_f64(secs)
        .map(Some)
        .map_err(|_err| FieldError::field(path, "duration out of range"))
}

pub(super) fn duration_to_secs_value(duration: Duration) -> Value {
    if duration.subsec_nanos() == 0 {
        Value::Number(Number::from(duration.as_secs()))
    } else {
        Number::from_f64(duration.as_secs_f64()).map_or_else(
            || Value::Number(Number::from(duration.as_secs())),
            Value::Number,
        )
    }
}

pub(super) fn parse_ip_strategy(raw: &str) -> Result<IpStrategy, FieldError> {
    match raw {
        "dual" => Ok(IpStrategy::Dual),
        "ipv4" => Ok(IpStrategy::Ipv4Only),
        "ipv6" => Ok(IpStrategy::Ipv6Only),
        "ipv4-prefer" => Ok(IpStrategy::PreferIpv4),
        "ipv6-prefer" => Ok(IpStrategy::PreferIpv6),
        _ => Err(FieldError::field(
            "ip-version",
            format!("unsupported value \"{raw}\""),
        )),
    }
}

pub(super) const fn ip_strategy_as_clash(strategy: IpStrategy) -> &'static str {
    match strategy {
        IpStrategy::Dual => "dual",
        IpStrategy::Ipv4Only => "ipv4",
        IpStrategy::Ipv6Only => "ipv6",
        IpStrategy::PreferIpv4 => "ipv4-prefer",
        IpStrategy::PreferIpv6 => "ipv6-prefer",
    }
}

pub(super) fn parse_udp_over_tcp(
    proxy: &Map<String, Value>,
) -> Result<Option<UdpOverTcp>, FieldError> {
    let enabled = helpers::optional_bool(proxy, "udp-over-tcp", "udp-over-tcp")? == Some(true);
    let version = match proxy.get("udp-over-tcp-version").filter(|v| !v.is_null()) {
        None => None,
        Some(value) => match helpers::parse_u64_exact(value) {
            Some(1) => Some(1_u8),
            Some(2) => Some(2_u8),
            _ => {
                return Err(FieldError::field("udp-over-tcp-version", "expected 1 or 2"));
            }
        },
    };
    Ok(enabled.then_some(UdpOverTcp { version }))
}

pub(super) fn emit_udp_over_tcp(out: &mut Map<String, Value>, udp_over_tcp: Option<UdpOverTcp>) {
    if let Some(uot) = udp_over_tcp {
        out.insert("udp-over-tcp".to_owned(), Value::Bool(true));
        insert_opt_u8(out, "udp-over-tcp-version", uot.version);
    }
}

pub(super) fn parse_dial(proxy: &Map<String, Value>) -> Result<DialOptions, FieldError> {
    let ip_version = optional_enum_str(proxy, "ip-version", "ip-version", IP_VERSIONS)?
        .map(parse_ip_strategy)
        .transpose()?;
    Ok(DialOptions {
        detour: helpers::optional_str(proxy, "dialer-proxy", "dialer-proxy")?.map(str::to_owned),
        bind_interface: helpers::optional_str(proxy, "interface-name", "interface-name")?
            .map(str::to_owned),
        routing_mark: helpers::optional_u32(proxy, "routing-mark", "routing-mark")?,
        send_through: None,
        tcp_fast_open: helpers::optional_bool(proxy, "tfo", "tfo")?,
        tcp_multi_path: helpers::optional_bool(proxy, "mptcp", "mptcp")?,
        udp_enabled: helpers::optional_bool(proxy, "udp", "udp")?,
        ip_version,
    })
}

pub(super) fn emit_dial(
    out: &mut Map<String, Value>,
    dial: &DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) {
    insert_opt_bool(out, "udp", dial.udp_enabled);
    insert_opt_str(out, "ip-version", dial.ip_version.map(ip_strategy_as_clash));
    insert_opt_bool(out, "tfo", dial.tcp_fast_open);
    insert_opt_bool(out, "mptcp", dial.tcp_multi_path);
    insert_opt_str(out, "interface-name", dial.bind_interface.as_deref());
    insert_opt_u32(out, "routing-mark", dial.routing_mark);
    insert_opt_str(out, "dialer-proxy", dial.detour.as_deref());
    if dial.send_through.is_some() {
        warnings.push(format!(
            "proxy \"{tag}\": dropped \"send_through\" (unsupported by Clash)"
        ));
    }
}

pub(super) fn parse_mkcp_header(raw: &str) -> Result<Option<MkcpHeader>, FieldError> {
    match raw.to_ascii_lowercase().as_str() {
        "" | "none" | "noop" => Ok(None),
        "srtp" => Ok(Some(MkcpHeader::Srtp)),
        "utp" => Ok(Some(MkcpHeader::Utp)),
        "wechat-video" | "wechat" => Ok(Some(MkcpHeader::WechatVideo)),
        "dtls" => Ok(Some(MkcpHeader::Dtls)),
        "wireguard" => Ok(Some(MkcpHeader::Wireguard)),
        "dns" => Ok(Some(MkcpHeader::Dns)),
        _ => Err(FieldError::field(
            "mkcp-opts.header",
            format!("unsupported mKCP header \"{raw}\""),
        )),
    }
}

pub(super) fn parse_port_range(raw: &str, path: &str) -> Result<PortRange, FieldError> {
    let trimmed = raw.trim();
    if let Some((start_str, end_str)) = trimmed.split_once('-') {
        let start = parse_port_digits(start_str, path)?;
        let end = parse_port_digits(end_str, path)?;
        if start > end {
            return Err(FieldError::field(
                path,
                format!("invalid port range \"{raw}\" (start > end)"),
            ));
        }
        return Ok(PortRange { start, end });
    }
    let port = parse_port_digits(trimmed, path)?;
    Ok(PortRange {
        start: port,
        end: port,
    })
}

fn parse_port_digits(raw: &str, path: &str) -> Result<u16, FieldError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FieldError::field(path, format!("invalid port \"{raw}\"")));
    }
    raw.parse::<u16>()
        .ok()
        .filter(|&port| port >= 1)
        .ok_or_else(|| FieldError::field(path, format!("port out of range \"{raw}\"")))
}

pub(super) fn parse_reality_opts(
    map: &Map<String, Value>,
    path: &str,
) -> Result<Option<RealityOptions>, FieldError> {
    let Some(opts) = helpers::optional_object(map, "reality-opts", path)? else {
        return Ok(None);
    };
    let public_key = helpers::required_str(opts, "public-key", &format!("{path}.public-key"))?;
    let short_id = helpers::optional_str(opts, "short-id", &format!("{path}.short-id"))?;
    let spider_x = helpers::optional_str(opts, "spider-x", &format!("{path}.spider-x"))?;
    Ok(Some(RealityOptions {
        public_key: public_key.to_owned(),
        short_id: short_id.map(str::to_owned),
        spider_x: spider_x.map(str::to_owned),
    }))
}

pub(super) fn parse_ech_opts(
    map: &Map<String, Value>,
    path: &str,
) -> Result<Option<EchOptions>, FieldError> {
    let Some(opts) = helpers::optional_object(map, "ech-opts", path)? else {
        return Ok(None);
    };
    let enable = helpers::required_bool(opts, "enable", &format!("{path}.enable"))?;
    let config = helpers::optional_str(opts, "config", &format!("{path}.config"))?;
    let query_server_name = helpers::optional_str(
        opts,
        "query-server-name",
        &format!("{path}.query-server-name"),
    )?;
    if !enable {
        return Ok(None);
    }
    Ok(Some(EchOptions {
        config_base64: config.and_then(ir::ech_pem_to_base64),
        query_server_name: query_server_name.map(str::to_owned),
    }))
}

pub(super) fn parse_tls_fields(
    proxy: &Map<String, Value>,
    enabled: bool,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<TlsOptions, FieldError> {
    let sni = helpers::optional_str(proxy, "sni", "sni")?;
    let servername = helpers::optional_str(proxy, "servername", "servername")?;
    let insecure =
        helpers::optional_bool(proxy, "skip-cert-verify", "skip-cert-verify")? == Some(true);
    let alpn = helpers::optional_string_array(proxy, "alpn", "alpn")?.unwrap_or_default();
    let fingerprint = helpers::optional_str(proxy, "fingerprint", "fingerprint")?;
    let client_fp = helpers::optional_str(proxy, "client-fingerprint", "client-fingerprint")?;
    let certificate = helpers::optional_str(proxy, "certificate", "certificate")?;
    let private_key = helpers::optional_str(proxy, "private-key", "private-key")?;
    let reality = parse_reality_opts(proxy, "reality-opts")?;
    let ech = parse_ech_opts(proxy, "ech-opts")?;

    let mut pinned_cert_sha256 = Vec::new();
    if let Some(fp) = fingerprint {
        if let Some(digest) = ir::parse_sha256_hex(fp) {
            pinned_cert_sha256.push(digest);
        } else if enabled {
            warnings.push(format!(
                "proxy \"{tag}\": dropped non-SHA-256 hex fingerprint \"{fp}\""
            ));
        }
    }

    let cert_lines = certificate
        .map(ir::split_pem_lines)
        .filter(|lines| !lines.is_empty());
    let key_lines = private_key
        .map(ir::split_pem_lines)
        .filter(|lines| !lines.is_empty());
    let client_identity = match (cert_lines, key_lines) {
        (Some(certificate_pem), Some(private_key_pem)) => Some(ClientTlsIdentity {
            certificate_pem,
            private_key_pem,
        }),
        (Some(_), None) | (None, Some(_)) => {
            if enabled {
                warnings.push(format!(
                    "proxy \"{tag}\": dropped incomplete mutual-TLS client certificate/key pair"
                ));
            }
            None
        }
        (None, None) => None,
    };

    Ok(TlsOptions {
        enabled,
        server_name: sni.or(servername).map(str::to_owned),
        insecure,
        alpn,
        pinned_cert_sha256,
        client_identity,
        ca_certificate_pem: Vec::new(),
        utls_fingerprint: client_fp.map(str::to_owned),
        reality,
        ech,
    })
}

pub(super) fn emit_tls_fields(
    out: &mut Map<String, Value>,
    tls: &TlsOptions,
    emit_tls_flag: bool,
    use_servername_key: bool,
    tag: &str,
    warnings: &mut Vec<String>,
) {
    if emit_tls_flag && tls.enabled {
        out.insert("tls".to_owned(), Value::Bool(true));
    }
    let sni_key = if use_servername_key {
        "servername"
    } else {
        "sni"
    };
    insert_opt_str(out, sni_key, tls.server_name.as_deref());
    if tls.insecure {
        out.insert("skip-cert-verify".to_owned(), Value::Bool(true));
    }
    insert_string_list(out, "alpn", &tls.alpn);
    if let Some(first_digest) = tls.pinned_cert_sha256.first() {
        out.insert(
            "fingerprint".to_owned(),
            Value::String(ir::format_sha256_hex(first_digest)),
        );
        if tls.pinned_cert_sha256.len() > 1 {
            warnings.push(format!(
                "proxy \"{tag}\": Clash supports only one certificate fingerprint; dropped {} extra pin(s)",
                tls.pinned_cert_sha256.len() - 1
            ));
        }
    }
    insert_opt_str(out, "client-fingerprint", tls.utls_fingerprint.as_deref());
    if let Some(identity) = &tls.client_identity
        && let (Some(cert), Some(key)) = (
            ir::join_pem_lines(&identity.certificate_pem),
            ir::join_pem_lines(&identity.private_key_pem),
        )
    {
        out.insert("certificate".to_owned(), Value::String(cert));
        out.insert("private-key".to_owned(), Value::String(key));
    }
    if !tls.ca_certificate_pem.is_empty() {
        warnings.push(format!(
            "proxy \"{tag}\": dropped custom CA certificate (unsupported by Clash TLS fields)"
        ));
    }
    if let Some(reality) = &tls.reality {
        let mut obj = Map::new();
        obj.insert(
            "public-key".to_owned(),
            Value::String(reality.public_key.clone()),
        );
        insert_opt_str(&mut obj, "short-id", reality.short_id.as_deref());
        insert_opt_str(&mut obj, "spider-x", reality.spider_x.as_deref());
        out.insert("reality-opts".to_owned(), Value::Object(obj));
    }
    if let Some(ech) = &tls.ech {
        let mut obj = Map::new();
        obj.insert("enable".to_owned(), Value::Bool(true));
        insert_opt_str(&mut obj, "config", ech.config_base64.as_deref());
        insert_opt_str(
            &mut obj,
            "query-server-name",
            ech.query_server_name.as_deref(),
        );
        out.insert("ech-opts".to_owned(), Value::Object(obj));
    }
}

pub(super) fn parse_multiplex(
    smux: Option<&Value>,
) -> Result<Option<MultiplexOptions>, FieldError> {
    let Some(value) = smux.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let obj = value
        .as_object()
        .ok_or_else(|| FieldError::field("smux", "expected object"))?;
    if helpers::optional_bool(obj, "enabled", "smux.enabled")? != Some(true) {
        return Ok(None);
    }

    let protocol = match helpers::optional_str(obj, "protocol", "smux.protocol")? {
        None => None,
        Some("smux") => Some(MuxProtocol::Smux),
        Some("yamux") => Some(MuxProtocol::Yamux),
        Some("h2mux") => Some(MuxProtocol::H2Mux),
        Some(other) => {
            return Err(FieldError::field(
                "smux.protocol",
                format!("unsupported multiplex protocol \"{other}\""),
            ));
        }
    };

    let brutal = if let Some(brutal_obj) =
        helpers::optional_object(obj, "brutal-opts", "smux.brutal-opts")?
        && helpers::optional_bool(brutal_obj, "enabled", "smux.brutal-opts.enabled")? == Some(true)
    {
        let up_mbps = helpers::optional_u64(brutal_obj, "up", "smux.brutal-opts.up")?.unwrap_or(0);
        let down_mbps =
            helpers::optional_u64(brutal_obj, "down", "smux.brutal-opts.down")?.unwrap_or(0);
        Some(BrutalSpeed { up_mbps, down_mbps })
    } else {
        None
    };

    Ok(Some(MultiplexOptions {
        protocol,
        max_connections: helpers::optional_u32(obj, "max-connections", "smux.max-connections")?,
        min_streams: helpers::optional_u32(obj, "min-streams", "smux.min-streams")?,
        max_streams: helpers::optional_u32(obj, "max-streams", "smux.max-streams")?,
        padding: helpers::optional_bool(obj, "padding", "smux.padding")?,
        brutal,
        concurrency: None,
        xudp_concurrency: None,
        xudp_proxy_udp443: None,
    }))
}

pub(super) fn emit_multiplex(
    out: &mut Map<String, Value>,
    mux: &MultiplexOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) {
    let has_clash_fields = mux.protocol.is_some()
        || mux.max_connections.is_some()
        || mux.min_streams.is_some()
        || mux.max_streams.is_some()
        || mux.padding.is_some()
        || mux.brutal.is_some();
    let has_xray_fields = mux.concurrency.is_some()
        || mux.xudp_concurrency.is_some()
        || mux.xudp_proxy_udp443.is_some();
    if has_xray_fields {
        warnings.push(format!(
            "proxy \"{tag}\": dropped Xray-only multiplex fields (unsupported by Clash smux)"
        ));
    }
    if !has_clash_fields && has_xray_fields {
        return;
    }

    let mut obj = Map::new();
    obj.insert("enabled".to_owned(), Value::Bool(true));
    if let Some(protocol) = mux.protocol {
        let name = match protocol {
            MuxProtocol::Smux => "smux",
            MuxProtocol::Yamux => "yamux",
            MuxProtocol::H2Mux => "h2mux",
        };
        obj.insert("protocol".to_owned(), Value::String(name.to_owned()));
    }
    insert_opt_u32(&mut obj, "max-connections", mux.max_connections);
    insert_opt_u32(&mut obj, "min-streams", mux.min_streams);
    insert_opt_u32(&mut obj, "max-streams", mux.max_streams);
    insert_opt_bool(&mut obj, "padding", mux.padding);
    if let Some(brutal) = mux.brutal {
        let mut brutal_obj = Map::new();
        brutal_obj.insert("enabled".to_owned(), Value::Bool(true));
        brutal_obj.insert("up".to_owned(), Value::Number(Number::from(brutal.up_mbps)));
        brutal_obj.insert(
            "down".to_owned(),
            Value::Number(Number::from(brutal.down_mbps)),
        );
        obj.insert("brutal-opts".to_owned(), Value::Object(brutal_obj));
    }
    out.insert("smux".to_owned(), Value::Object(obj));
}

pub(super) fn strip_host_header(
    headers: &BTreeMap<String, String>,
) -> (Option<String>, BTreeMap<String, String>) {
    let mut host = None;
    let mut remaining = BTreeMap::new();
    for (key, value) in headers {
        if key.eq_ignore_ascii_case("host") {
            if host.is_none() {
                host = Some(value.clone());
            }
        } else {
            remaining.insert(key.clone(), value.clone());
        }
    }
    (host, remaining)
}

pub(super) fn insert_opt_str(out: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(text) = value {
        out.insert(key.to_owned(), Value::String(text.to_owned()));
    }
}

pub(super) fn insert_opt_bool(out: &mut Map<String, Value>, key: &str, value: Option<bool>) {
    if let Some(flag) = value {
        out.insert(key.to_owned(), Value::Bool(flag));
    }
}

pub(super) fn insert_opt_u32(out: &mut Map<String, Value>, key: &str, value: Option<u32>) {
    if let Some(num) = value {
        out.insert(key.to_owned(), Value::Number(Number::from(num)));
    }
}

pub(super) fn insert_opt_u64(out: &mut Map<String, Value>, key: &str, value: Option<u64>) {
    if let Some(num) = value {
        out.insert(key.to_owned(), Value::Number(Number::from(num)));
    }
}

pub(super) fn insert_opt_i64(out: &mut Map<String, Value>, key: &str, value: Option<i64>) {
    if let Some(num) = value {
        out.insert(key.to_owned(), Value::Number(Number::from(num)));
    }
}

pub(super) fn insert_opt_u16(out: &mut Map<String, Value>, key: &str, value: Option<u16>) {
    if let Some(num) = value {
        out.insert(key.to_owned(), Value::Number(Number::from(num)));
    }
}

pub(super) fn insert_opt_u8(out: &mut Map<String, Value>, key: &str, value: Option<u8>) {
    if let Some(num) = value {
        out.insert(key.to_owned(), Value::Number(Number::from(num)));
    }
}

pub(super) fn insert_string_list(out: &mut Map<String, Value>, key: &str, items: &[String]) {
    if !items.is_empty() {
        out.insert(
            key.to_owned(),
            Value::Array(items.iter().cloned().map(Value::String).collect()),
        );
    }
}

pub(super) fn insert_string_map(
    out: &mut Map<String, Value>,
    key: &str,
    map: &BTreeMap<String, String>,
) {
    if !map.is_empty() {
        let obj: Map<String, Value> = map
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        out.insert(key.to_owned(), Value::Object(obj));
    }
}

pub(super) fn insert_string_vec_map(
    out: &mut Map<String, Value>,
    key: &str,
    map: &BTreeMap<String, Vec<String>>,
) {
    if !map.is_empty() {
        let obj: Map<String, Value> = map
            .iter()
            .map(|(k, values)| {
                (
                    k.clone(),
                    Value::Array(values.iter().cloned().map(Value::String).collect()),
                )
            })
            .collect();
        out.insert(key.to_owned(), Value::Object(obj));
    }
}
