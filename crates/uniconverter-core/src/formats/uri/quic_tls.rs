//! QUIC and TLS-based share URI codecs (`hysteria2://`, `hysteria://`, `tuic://`, `anytls://`).

use crate::formats::uri::common::{self, ParsedUri, QueryBuilder};
use crate::formats::uri::tls_transport;
use crate::ir::{
    AnyTlsProxy, Hysteria2Proxy, HysteriaProxy, IrNode, IrProtocol, TlsOptions, TuicProxy,
};

pub(crate) fn parse_hysteria2(raw: &str) -> Result<Vec<IrNode>, &'static str> {
    let parsed = ParsedUri::parse(raw, false)?;
    let password = match parsed.raw_userinfo.as_deref() {
        Some(raw_user) => common::percent_decode(raw_user)?,
        None => parsed
            .query
            .get("auth")
            .ok_or("missing Hysteria2 password")?
            .to_owned(),
    };
    if password.is_empty() {
        return Err("missing Hysteria2 password");
    }

    let obfs_salamander_password = match parsed.query.get("obfs") {
        Some("salamander") => Some(
            parsed
                .query
                .get_any(&["obfs-password", "obfs_password"])
                .ok_or("hysteria2 salamander obfs requires obfs-password")?
                .to_owned(),
        ),
        Some("none") | None => None,
        Some(_) => return Err("unsupported hysteria2 obfs mode"),
    };
    let server_ports = match parsed.query.get("mport") {
        Some(raw_ports) => common::parse_port_ranges(raw_ports)?,
        None => Vec::new(),
    };
    let up_mbps = parsed
        .query
        .get_any(&["upmbps", "up"])
        .map(common::parse_mbps)
        .transpose()?;
    let down_mbps = parsed
        .query
        .get_any(&["downmbps", "down"])
        .map(common::parse_mbps)
        .transpose()?;
    let hop_interval = parsed
        .query
        .get_any(&["hop-interval", "hop_interval"])
        .map(str::to_owned);
    let tls = parse_mandatory_tls(&parsed)?;

    let tag = parsed.tag_or_default("hysteria2");
    Ok(vec![IrNode::new(
        tag,
        IrProtocol::Hysteria2(Hysteria2Proxy {
            server: parsed.host,
            port: parsed.port,
            server_ports,
            hop_interval,
            up_mbps,
            down_mbps,
            password,
            obfs_salamander_password,
            tls,
        }),
    )])
}

pub(crate) fn emit_hysteria2(
    node: &IrNode,
    proxy: &Hysteria2Proxy,
    warnings: &mut Vec<String>,
) -> String {
    let mut query = QueryBuilder::default();
    tls_transport::emit_tls_common_fields(&proxy.tls, &node.tag, &mut query, warnings);
    warn_unrepresentable_tls_extras(&proxy.tls, &node.tag, warnings);
    if let Some(obfs_pw) = &proxy.obfs_salamander_password {
        query.push("obfs", "salamander");
        query.push("obfs-password", obfs_pw);
    }
    if !proxy.server_ports.is_empty() {
        let ports: Vec<String> = proxy
            .server_ports
            .iter()
            .map(|range| range.format_dash())
            .collect();
        query.push("mport", ports.join(","));
    }
    if let Some(up) = proxy.up_mbps {
        query.push("upmbps", up.to_string());
    }
    if let Some(down) = proxy.down_mbps {
        query.push("downmbps", down.to_string());
    }
    query.push_opt("hop-interval", proxy.hop_interval.as_deref());

    let userinfo = common::encode_userinfo(&proxy.password);
    common::format_uri(
        "hysteria2",
        Some(&userinfo),
        &proxy.server,
        proxy.port,
        &query,
        &node.tag,
    )
}

pub(crate) fn parse_hysteria(raw: &str) -> Result<Vec<IrNode>, &'static str> {
    let parsed = ParsedUri::parse(raw, false)?;
    let auth_str = parsed.query.get("auth").map(str::to_owned);
    let protocol = parsed.query.get("protocol").map(str::to_owned);
    let up = parsed
        .query
        .get_any(&["upmbps", "up"])
        .map_or_default(normalize_bandwidth);
    let down = parsed
        .query
        .get_any(&["downmbps", "down"])
        .map_or_default(normalize_bandwidth);
    let obfs = parsed
        .query
        .get_any(&["obfsParam", "obfs_param"])
        .or_else(|| {
            parsed
                .query
                .get("obfs")
                .filter(|v| *v != "none" && *v != "xplus")
        })
        .map(str::to_owned);
    let tls = parse_mandatory_tls(&parsed)?;

    let tag = parsed.tag_or_default("hysteria");
    Ok(vec![IrNode::new(
        tag,
        IrProtocol::Hysteria(HysteriaProxy {
            server: parsed.host,
            port: parsed.port,
            protocol,
            up,
            down,
            obfs,
            auth_str,
            tls,
        }),
    )])
}

pub(crate) fn emit_hysteria(
    node: &IrNode,
    proxy: &HysteriaProxy,
    warnings: &mut Vec<String>,
) -> String {
    let mut query = QueryBuilder::default();
    query.push_opt("auth", proxy.auth_str.as_deref());
    query.push_opt("peer", proxy.tls.server_name.as_deref());
    if !proxy.up.is_empty() {
        query.push("upmbps", strip_mbps_suffix(&proxy.up));
    }
    if !proxy.down.is_empty() {
        query.push("downmbps", strip_mbps_suffix(&proxy.down));
    }
    query.push_opt("protocol", proxy.protocol.as_deref());
    if let Some(obfs) = &proxy.obfs {
        query.push("obfs", "xplus");
        query.push("obfsParam", obfs);
    }
    query.push_bool_flag("insecure", proxy.tls.insecure);
    if !proxy.tls.alpn.is_empty() {
        query.push("alpn", proxy.tls.alpn.join(","));
    }
    tls_transport::push_sha256_pins(&proxy.tls, &mut query);
    if proxy.tls.utls_fingerprint.is_some() {
        warnings.push(format!(
            "node \"{}\": omitted utls_fingerprint not representable in Hysteria v1 URI",
            node.tag
        ));
    }
    if proxy.tls.ech.is_some() {
        warnings.push(format!(
            "node \"{}\": omitted ECH settings not representable in Hysteria v1 URI",
            node.tag
        ));
    }
    if proxy.tls.reality.is_some() {
        warnings.push(format!(
            "node \"{}\": omitted REALITY settings not representable in Hysteria v1 URI",
            node.tag
        ));
    }
    warn_unrepresentable_tls_extras(&proxy.tls, &node.tag, warnings);

    common::format_uri(
        "hysteria",
        None,
        &proxy.server,
        proxy.port,
        &query,
        &node.tag,
    )
}

pub(crate) fn parse_tuic(raw: &str) -> Result<Vec<IrNode>, &'static str> {
    let parsed = ParsedUri::parse(raw, false)?;
    let raw_userinfo = parsed.raw_userinfo.as_deref().ok_or("missing TUIC uuid")?;
    let (uuid, password) = if let Some((raw_uuid, raw_pw)) = raw_userinfo.split_once(':') {
        let uuid = common::percent_decode(raw_uuid)?;
        let pw = common::percent_decode(raw_pw)?;
        (uuid, (!pw.is_empty()).then_some(pw))
    } else {
        (common::percent_decode(raw_userinfo)?, None)
    };
    if uuid.is_empty() {
        return Err("missing TUIC uuid");
    }

    let congestion_control = parsed
        .query
        .get_any(&["congestion_control", "congestion-control"])
        .map(str::to_owned);
    let udp_relay_mode = parsed
        .query
        .get_any(&["udp_relay_mode", "udp-relay-mode"])
        .map(str::to_owned);
    let zero_rtt_handshake =
        parsed
            .query
            .get_bool_any(&["zero_rtt_handshake", "reduce_rtt", "reduce-rtt"])?;
    let udp_over_stream = parsed
        .query
        .get_bool_any(&["udp_over_stream", "udp-over-stream"])?;
    let heartbeat_ms = parsed.query.get_u32_any(&["heartbeat"])?.map(u64::from);
    let tls = parse_mandatory_tls(&parsed)?;

    let tag = parsed.tag_or_default("tuic");
    Ok(vec![IrNode::new(
        tag,
        IrProtocol::Tuic(TuicProxy {
            server: parsed.host,
            port: parsed.port,
            uuid,
            password,
            heartbeat_ms,
            zero_rtt_handshake,
            udp_relay_mode,
            congestion_control,
            udp_over_stream,
            tls,
        }),
    )])
}

pub(crate) fn emit_tuic(node: &IrNode, proxy: &TuicProxy, warnings: &mut Vec<String>) -> String {
    let mut query = QueryBuilder::default();
    query.push_opt("sni", proxy.tls.server_name.as_deref());
    query.push_opt("fp", proxy.tls.utls_fingerprint.as_deref());
    if !proxy.tls.alpn.is_empty() {
        query.push("alpn", proxy.tls.alpn.join(","));
    }
    query.push_opt("congestion_control", proxy.congestion_control.as_deref());
    query.push_opt("udp_relay_mode", proxy.udp_relay_mode.as_deref());
    if proxy.zero_rtt_handshake == Some(true) {
        query.push("zero_rtt_handshake", "1");
    }
    if proxy.tls.insecure {
        query.push("allow_insecure", "1");
    }
    if proxy.udp_over_stream == Some(true) {
        query.push("udp_over_stream", "1");
    }
    if let Some(hb) = proxy.heartbeat_ms {
        query.push("heartbeat", hb.to_string());
    }
    tls_transport::push_sha256_pins(&proxy.tls, &mut query);
    if let Some(ech) = &proxy.tls.ech {
        query.push_opt("ech", ech.config_base64.as_deref());
        if ech.query_server_name.is_some() {
            warnings.push(format!(
                "node \"{}\": omitted ech.query_server_name not representable in URI",
                node.tag
            ));
        }
    }
    if proxy.tls.reality.is_some() {
        warnings.push(format!(
            "node \"{}\": omitted REALITY settings not representable in TUIC URI",
            node.tag
        ));
    }
    warn_unrepresentable_tls_extras(&proxy.tls, &node.tag, warnings);

    let encoded_uuid = common::encode_userinfo(&proxy.uuid);
    let userinfo = match &proxy.password {
        Some(pw) if !pw.is_empty() => format!("{encoded_uuid}:{}", common::encode_userinfo(pw)),
        _ => encoded_uuid,
    };
    common::format_uri(
        "tuic",
        Some(&userinfo),
        &proxy.server,
        proxy.port,
        &query,
        &node.tag,
    )
}

pub(crate) fn parse_anytls(raw: &str) -> Result<Vec<IrNode>, &'static str> {
    let parsed = ParsedUri::parse(raw, false)?;
    let raw_password = parsed
        .raw_userinfo
        .as_deref()
        .ok_or("missing AnyTLS password")?;
    let password = common::percent_decode(raw_password)?;
    if password.is_empty() {
        return Err("missing AnyTLS password");
    }

    let idle_session_check_interval = parsed
        .query
        .get_any(&["idle_session_check_interval", "idle-session-check-interval"])
        .map(common::parse_duration)
        .transpose()?;
    let idle_session_timeout = parsed
        .query
        .get_any(&["idle_session_timeout", "idle-session-timeout"])
        .map(common::parse_duration)
        .transpose()?;
    let min_idle_session = parsed
        .query
        .get_u32_any(&["min_idle_session", "min-idle-session"])?;
    let tls = parse_mandatory_tls(&parsed)?;

    let tag = parsed.tag_or_default("anytls");
    Ok(vec![IrNode::new(
        tag,
        IrProtocol::AnyTls(AnyTlsProxy {
            server: parsed.host,
            port: parsed.port,
            password,
            idle_session_check_interval,
            idle_session_timeout,
            min_idle_session,
            tls,
        }),
    )])
}

pub(crate) fn emit_anytls(
    node: &IrNode,
    proxy: &AnyTlsProxy,
    warnings: &mut Vec<String>,
) -> String {
    let mut query = QueryBuilder::default();
    tls_transport::emit_tls_common_fields(&proxy.tls, &node.tag, &mut query, warnings);
    warn_unrepresentable_tls_extras(&proxy.tls, &node.tag, warnings);
    if let Some(interval) = proxy.idle_session_check_interval {
        query.push(
            "idle_session_check_interval",
            common::format_duration(interval),
        );
    }
    if let Some(timeout) = proxy.idle_session_timeout {
        query.push("idle_session_timeout", common::format_duration(timeout));
    }
    if let Some(min_idle) = proxy.min_idle_session {
        query.push("min_idle_session", min_idle.to_string());
    }

    let userinfo = common::encode_userinfo(&proxy.password);
    common::format_uri(
        "anytls",
        Some(&userinfo),
        &proxy.server,
        proxy.port,
        &query,
        &node.tag,
    )
}

fn parse_mandatory_tls(parsed: &ParsedUri) -> Result<TlsOptions, &'static str> {
    tls_transport::parse_mandatory_tls_query(&parsed.query)
}

fn warn_unrepresentable_tls_extras(tls: &TlsOptions, tag: &str, warnings: &mut Vec<String>) {
    if tls.client_identity.is_some() {
        warnings.push(format!(
            "node \"{tag}\": omitted mTLS client_identity not representable in URI"
        ));
    }
    if !tls.ca_certificate_pem.is_empty() {
        warnings.push(format!(
            "node \"{tag}\": omitted custom ca_certificate_pem not representable in URI"
        ));
    }
}

fn normalize_bandwidth(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.bytes().all(|b| b.is_ascii_digit()) && !trimmed.is_empty() {
        format!("{trimmed} Mbps")
    } else {
        trimmed.to_owned()
    }
}

fn strip_mbps_suffix(raw: &str) -> String {
    common::parse_mbps(raw).map_or_else(|_err| raw.trim().to_owned(), |n| n.to_string())
}
