//! WireGuard, SOCKS5, HTTP(S), Snell, and NaiveProxy share URI codecs.

use crate::formats;
use crate::formats::uri::common::{self, ParsedUri, QueryBuilder};
use crate::formats::uri::tls_transport;
use crate::ir::{
    self, EchOptions, HttpProxy, IrNode, IrProtocol, NaiveNetwork, NaiveProxy, SnellProxy,
    Socks5Proxy, TlsOptions, UdpOverTcp, WireGuardPeer, WireGuardProxy,
};
use crate::wire::base64_text;

const MAX_SOCKS_USERINFO_BYTES: usize = 4096;

const AWG_QUERY_KEYS: &[&str] = &[
    "awg",
    "jc",
    "jmin",
    "jmax",
    "s1",
    "s2",
    "s3",
    "s4",
    "h1",
    "h2",
    "h3",
    "h4",
    "i1",
    "i2",
    "i3",
    "i4",
    "i5",
    "header-protection-key",
    "header_protection_key",
    "content-padding-addition",
    "content_padding_addition",
    "rekey-after-time",
    "rekey_after_time",
    "rekey-timeout",
    "rekey_timeout",
    "reject-after-time",
    "reject_after_time",
    "keepalive-timeout",
    "keepalive_timeout",
    "max-handshake-attempts",
    "max_handshake_attempts",
    "random-trailers",
    "random_trailers",
    "disable-cookies",
    "disable_cookies",
];

pub(crate) fn parse_wireguard(raw: &str) -> Result<Vec<IrNode>, &'static str> {
    let parsed = ParsedUri::parse(raw, true)?;
    if parsed.query.has_any(AWG_QUERY_KEYS) {
        return Err("AmneziaWG options are not representable in wireguard URI");
    }

    let raw_key = parsed
        .raw_userinfo
        .as_deref()
        .ok_or("missing WireGuard private key")?;
    let private_key = common::percent_decode(raw_key)?;
    if private_key.is_empty() {
        return Err("missing WireGuard private key");
    }

    let public_key = parsed
        .query
        .get_base64_any(&["publickey", "public_key", "public-key"])
        .ok_or("missing WireGuard publickey")?;
    let preshared_key =
        parsed
            .query
            .get_base64_any(&["presharedkey", "preshared_key", "preshared-key", "psk"]);
    let address_cidr = parsed
        .query
        .get_any(&["address", "ip"])
        .map_or_default(common::split_csv);
    let mtu = parsed.query.get_u32_any(&["mtu"])?;
    let reserved = parsed
        .query
        .get("reserved")
        .map(parse_reserved_bytes)
        .transpose()?;
    let persistent_keepalive_interval = parsed
        .query
        .get_u16_any(&["keepalive", "persistent_keepalive_interval"])?;
    let allowed_ips = parsed
        .query
        .get_any(&["allowed_ips", "allowed-ips"])
        .map_or_default(common::split_csv);

    let tag = parsed.tag_or_default("wireguard");
    Ok(vec![IrNode::new(
        tag,
        IrProtocol::WireGuard(Box::new(WireGuardProxy {
            address_cidr,
            private_key,
            mtu,
            peers: vec![WireGuardPeer {
                server: Some(parsed.host),
                port: Some(parsed.port),
                public_key,
                preshared_key,
                allowed_ips,
                persistent_keepalive_interval,
                reserved,
            }],
            awg: None,
        })),
    )])
}

pub(crate) fn emit_wireguard(
    node: &IrNode,
    proxy: &WireGuardProxy,
) -> Result<String, &'static str> {
    if proxy.awg.is_some() {
        return Err("AmneziaWG options cannot be represented in wireguard URI");
    }
    if proxy.peers.len() != 1 {
        return Err("wireguard URI requires exactly one peer");
    }
    let peer = &proxy.peers[0];
    let host = peer
        .server
        .as_deref()
        .ok_or("wireguard peer is missing server")?;
    let port = peer.port.ok_or("wireguard peer is missing port")?;

    let mut query = QueryBuilder::default();
    query.push("publickey", &peer.public_key);
    query.push_opt("presharedkey", peer.preshared_key.as_deref());
    if !proxy.address_cidr.is_empty() {
        query.push("address", proxy.address_cidr.join(","));
    }
    if let Some(mtu) = proxy.mtu {
        query.push("mtu", mtu.to_string());
    }
    if let Some(reserved) = &peer.reserved
        && !reserved.is_empty()
    {
        let text: Vec<String> = reserved.iter().map(u8::to_string).collect();
        query.push("reserved", text.join(","));
    }
    if let Some(keepalive) = peer.persistent_keepalive_interval {
        query.push("keepalive", keepalive.to_string());
    }
    if !peer.allowed_ips.is_empty() {
        query.push("allowed_ips", peer.allowed_ips.join(","));
    }

    let userinfo = common::encode_userinfo(&proxy.private_key);
    Ok(common::format_uri(
        "wireguard",
        Some(&userinfo),
        host,
        port,
        &query,
        &node.tag,
    ))
}

pub(crate) fn parse_socks5(raw: &str) -> Result<Vec<IrNode>, &'static str> {
    let parsed = ParsedUri::parse(raw, false)?;
    let (username, password) = parse_socks_credentials(parsed.raw_userinfo.as_deref())?;
    let tls = parse_optional_proxy_tls(&parsed)?;

    let tag = parsed.tag_or_default("socks5");
    Ok(vec![IrNode::new(
        tag,
        IrProtocol::Socks5(Socks5Proxy {
            server: parsed.host,
            port: parsed.port,
            username,
            password,
            tls,
        }),
    )])
}

pub(crate) fn emit_socks5(
    node: &IrNode,
    proxy: &Socks5Proxy,
    warnings: &mut Vec<String>,
) -> String {
    let mut query = QueryBuilder::default();
    if let Some(tls) = &proxy.tls
        && tls.enabled
    {
        tls_transport::emit_tls_query(Some(tls), false, &node.tag, &mut query, warnings);
    }
    let userinfo = format_optional_basic_auth(proxy.username.as_deref(), proxy.password.as_deref());
    common::format_uri(
        "socks5",
        userinfo.as_deref(),
        &proxy.server,
        proxy.port,
        &query,
        &node.tag,
    )
}

pub(crate) fn parse_http(raw: &str, is_https: bool) -> Result<Vec<IrNode>, &'static str> {
    let parsed = ParsedUri::parse(raw, false)?;
    let (username, password) = parse_basic_auth(parsed.raw_userinfo.as_deref())?;
    let tls = if is_https {
        Some(tls_transport::parse_mandatory_tls_query(&parsed.query)?)
    } else {
        None
    };

    let scheme = if is_https { "https" } else { "http" };
    let tag = parsed.tag_or_default(scheme);
    Ok(vec![IrNode::new(
        tag,
        IrProtocol::Http(HttpProxy {
            server: parsed.host,
            port: parsed.port,
            username,
            password,
            tls,
        }),
    )])
}

pub(crate) fn emit_http(node: &IrNode, proxy: &HttpProxy, warnings: &mut Vec<String>) -> String {
    let is_https = proxy.tls.as_ref().is_some_and(|tls| tls.enabled);
    let mut query = QueryBuilder::default();
    if is_https && let Some(tls) = &proxy.tls {
        tls_transport::emit_tls_common_fields(tls, &node.tag, &mut query, warnings);
        if tls.client_identity.is_some() {
            warnings.push(format!(
                "node \"{}\": omitted mTLS client_identity not representable in HTTPS URI",
                node.tag
            ));
        }
        if !tls.ca_certificate_pem.is_empty() {
            warnings.push(format!(
                "node \"{}\": omitted custom ca_certificate_pem not representable in HTTPS URI",
                node.tag
            ));
        }
    }

    let userinfo = format_optional_basic_auth(proxy.username.as_deref(), proxy.password.as_deref());
    let scheme = if is_https { "https" } else { "http" };
    common::format_uri(
        scheme,
        userinfo.as_deref(),
        &proxy.server,
        proxy.port,
        &query,
        &node.tag,
    )
}

pub(crate) fn parse_snell(raw: &str) -> Result<Vec<IrNode>, &'static str> {
    let parsed = ParsedUri::parse(raw, false)?;
    let psk = parsed
        .query
        .get("psk")
        .ok_or("missing Snell psk")?
        .to_owned();
    let version = parsed.query.get_u8_any(&["version"])?.unwrap_or(4);
    if version == 0 {
        return Err("Snell version must be positive");
    }
    let obfs_mode = parsed.query.get("obfs").map(str::to_owned);
    let obfs_host = parsed
        .query
        .get_any(&["obfs-host", "obfs_host"])
        .map(str::to_owned);
    let obfs_password = parsed
        .query
        .get_any(&["obfs-password", "obfs_password"])
        .map(str::to_owned);
    let obfs_version = parsed.query.get_u8_any(&["obfs-version", "obfs_version"])?;
    let reuse = parsed.query.get_bool_any(&["reuse"])?;

    let tag = parsed.tag_or_default("snell");
    Ok(vec![IrNode::new(
        tag,
        IrProtocol::Snell(SnellProxy {
            server: parsed.host,
            port: parsed.port,
            version,
            psk,
            reuse,
            obfs_mode,
            obfs_host,
            obfs_password,
            obfs_version,
        }),
    )])
}

pub(crate) fn emit_snell(node: &IrNode, proxy: &SnellProxy) -> String {
    let mut query = QueryBuilder::default();
    query.push("psk", &proxy.psk);
    query.push("version", proxy.version.to_string());
    query.push_opt("obfs", proxy.obfs_mode.as_deref());
    query.push_opt("obfs-host", proxy.obfs_host.as_deref());
    query.push_opt("obfs-password", proxy.obfs_password.as_deref());
    if let Some(obfs_ver) = proxy.obfs_version {
        query.push("obfs-version", obfs_ver.to_string());
    }
    if let Some(reuse) = proxy.reuse {
        query.push("reuse", if reuse { "1" } else { "0" });
    }
    common::format_uri("snell", None, &proxy.server, proxy.port, &query, &node.tag)
}

pub(crate) fn parse_naive(raw: &str, network: NaiveNetwork) -> Result<Vec<IrNode>, &'static str> {
    let parsed = ParsedUri::parse_with_default_port(raw, 443)?;
    let (username, password) = parse_basic_auth(parsed.raw_userinfo.as_deref())?;

    for val in parsed
        .query
        .get_all_any(&["insecure", "allowInsecure", "allow_insecure"])
    {
        if common::parse_bool(val)? {
            return Err("naive URI does not support insecure TLS");
        }
    }
    if parsed
        .query
        .get_all_any(&["security"])
        .into_iter()
        .any(|val| !val.eq_ignore_ascii_case("tls"))
    {
        return Err("naive URI requires TLS security");
    }
    if parsed.query.has_any(&["pbk"]) {
        return Err("naive URI does not support REALITY");
    }
    if parsed
        .query
        .has_any(&["alpn", "fp", "pinSHA256", "pinsha256", "pcs"])
    {
        return Err(
            "naive URI does not support custom ALPN, uTLS fingerprint, or certificate pins",
        );
    }

    let server_name = parsed.query.get_any(&["sni", "peer"]).map(str::to_owned);
    let ech = parsed.query.get_base64_any(&["ech"]).map(|val| EchOptions {
        config_base64: ir::ech_pem_to_base64(&val).or(Some(val)),
        query_server_name: None,
    });
    let mut extra_headers = Vec::new();
    for val in parsed
        .query
        .get_all_any(&["extra-headers", "extra_headers"])
    {
        extra_headers.extend(formats::parse_naive_header_lines(val)?);
    }
    let insecure_concurrency = parsed
        .query
        .get_u32_any(&["insecure-concurrency", "insecure_concurrency"])?;
    let udp_over_tcp = match parsed.query.get("uot") {
        None => None,
        Some(val) => match val.trim().to_ascii_lowercase().as_str() {
            "0" | "false" => None,
            "true" => Some(UdpOverTcp { version: None }),
            "1" => Some(UdpOverTcp { version: Some(1) }),
            "2" => Some(UdpOverTcp { version: Some(2) }),
            _ => return Err("invalid uot parameter (expected 1, true, or 2)"),
        },
    };
    let quic_congestion_control = parsed
        .query
        .get_any(&["congestion_control", "quic_congestion_control"])
        .map(str::to_owned);

    let scheme = if network == NaiveNetwork::Quic {
        "naive+quic"
    } else {
        "naive+https"
    };
    let tag = parsed.tag_or_default(scheme);
    Ok(vec![IrNode::new(
        tag,
        IrProtocol::Naive(NaiveProxy {
            server: parsed.host,
            port: parsed.port,
            username,
            password,
            network,
            insecure_concurrency,
            extra_headers,
            udp_over_tcp,
            quic_congestion_control,
            stream_receive_window: None,
            quic_session_receive_window: None,
            idle_timeout_secs: None,
            tunnel_timeout_secs: None,
            tls: TlsOptions {
                enabled: true,
                server_name,
                ech,
                ..TlsOptions::default()
            },
        }),
    )])
}

pub(crate) fn emit_naive(
    node: &IrNode,
    proxy: &NaiveProxy,
    warnings: &mut Vec<String>,
) -> Result<String, &'static str> {
    let scheme = match proxy.network {
        NaiveNetwork::Https => "naive+https",
        NaiveNetwork::Quic => "naive+quic",
        NaiveNetwork::Http => {
            return Err("plaintext HTTP NaiveProxy cannot be represented as a naive URI");
        }
    };
    if let Some((_, reason)) = formats::check_naive_tls_constraints(&proxy.tls, false) {
        return Err(reason);
    }
    if !proxy.tls.ca_certificate_pem.is_empty() {
        return Err("naive URI cannot represent custom CA certificates");
    }
    if let Some(ech) = &proxy.tls.ech
        && ech.query_server_name.is_some()
        && ech.config_base64.is_none()
    {
        return Err("naive URI cannot represent ech.query_server_name without config");
    }

    let extra_headers_crlf = formats::format_naive_headers_crlf(&proxy.extra_headers)?;

    let mut query = QueryBuilder::default();
    query.push_opt("sni", proxy.tls.server_name.as_deref());
    if !extra_headers_crlf.is_empty() {
        query.push("extra-headers", extra_headers_crlf);
    }
    if let Some(concurrency) = proxy.insecure_concurrency {
        query.push("insecure-concurrency", concurrency.to_string());
    }
    if let Some(uot) = proxy.udp_over_tcp {
        let value = match uot.version {
            Some(2) => "2",
            Some(1) => "1",
            _ => "true",
        };
        query.push("uot", value);
    }
    query.push_opt(
        "congestion_control",
        proxy.quic_congestion_control.as_deref(),
    );
    if let Some(ech) = &proxy.tls.ech {
        query.push_opt("ech", ech.config_base64.as_deref());
        if ech.query_server_name.is_some() {
            warnings.push(format!(
                "node \"{}\": omitted ech.query_server_name not representable in naive URI",
                node.tag
            ));
        }
    }

    let userinfo = format_optional_basic_auth(proxy.username.as_deref(), proxy.password.as_deref());
    Ok(common::format_uri(
        scheme,
        userinfo.as_deref(),
        &proxy.server,
        proxy.port,
        &query,
        &node.tag,
    ))
}

fn parse_reserved_bytes(raw: &str) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.push(
            item.parse::<u8>()
                .map_err(|_err| "invalid wireguard reserved byte")?,
        );
    }
    Ok(out)
}

fn parse_socks_credentials(
    raw_userinfo: Option<&str>,
) -> Result<(Option<String>, Option<String>), &'static str> {
    let Some(info) = raw_userinfo.filter(|s| !s.is_empty()) else {
        return Ok((None, None));
    };
    if info.contains(':') {
        return parse_basic_auth(Some(info));
    }
    if let Ok(decoded) = base64_text::decode_utf8(info, MAX_SOCKS_USERINFO_BYTES)
        && let Some((user, pass)) = decoded.split_once(':')
    {
        return Ok((
            (!user.is_empty()).then(|| user.to_owned()),
            (!pass.is_empty()).then(|| pass.to_owned()),
        ));
    }
    let user = common::percent_decode(info)?;
    Ok(((!user.is_empty()).then_some(user), None))
}

fn parse_basic_auth(
    raw_userinfo: Option<&str>,
) -> Result<(Option<String>, Option<String>), &'static str> {
    let Some(info) = raw_userinfo.filter(|s| !s.is_empty()) else {
        return Ok((None, None));
    };
    if let Some((raw_user, raw_pass)) = info.split_once(':') {
        let user = common::percent_decode(raw_user)?;
        let pass = common::percent_decode(raw_pass)?;
        Ok((
            (!user.is_empty()).then_some(user),
            (!pass.is_empty()).then_some(pass),
        ))
    } else {
        let user = common::percent_decode(info)?;
        Ok(((!user.is_empty()).then_some(user), None))
    }
}

fn format_optional_basic_auth(username: Option<&str>, password: Option<&str>) -> Option<String> {
    match (username, password) {
        (Some(user), Some(pass)) if !user.is_empty() && !pass.is_empty() => Some(format!(
            "{}:{}",
            common::encode_userinfo(user),
            common::encode_userinfo(pass)
        )),
        (Some(user), _) if !user.is_empty() => Some(common::encode_userinfo(user)),
        (None, Some(pass)) if !pass.is_empty() => {
            Some(format!(":{}", common::encode_userinfo(pass)))
        }
        _ => None,
    }
}

fn parse_optional_proxy_tls(parsed: &ParsedUri) -> Result<Option<TlsOptions>, &'static str> {
    let has_tls_flag = parsed.query.get_bool_any(&["tls"])?.unwrap_or(false);
    let has_security = parsed.query.get("security").is_some();
    if !has_tls_flag && !has_security {
        return Ok(None);
    }
    tls_transport::parse_tls_query(&parsed.query, has_tls_flag)
}
