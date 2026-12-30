//! Shared TLS and transport query-parameter parsing and emission for share URIs.

use std::collections::BTreeMap;
use std::str::FromStr as _;

use serde_json::{Map, Value};

use crate::formats::uri::common::{self, QueryBuilder, QueryParams};
use crate::ir::{
    EchOptions, GrpcTransport, H2Transport, Http1Transport, HttpUpgradeTransport, MkcpHeader,
    MkcpTransport, RangeOrInt, RealityOptions, TlsOptions, Transport, WsTransport, XhttpMode,
    XhttpReuseSettings, XhttpTransport, ech_pem_to_base64, format_sha256_hex, parse_sha256_base64,
    parse_sha256_hex,
};
use crate::wire::json;

/// Parses a single SHA-256 certificate pin from hex (plain or colon-separated) or Base64.
pub(crate) fn parse_sha256_pin(raw: &str) -> Result<[u8; 32], &'static str> {
    let cleaned = common::restore_base64_plus(raw.trim());
    parse_sha256_hex(&cleaned)
        .or_else(|| parse_sha256_base64(&cleaned))
        .ok_or("invalid pinSHA256 digest")
}

/// Parses comma-separated or repeated `pinSHA256` query parameters.
pub(crate) fn parse_pin_list(query: &QueryParams) -> Result<Vec<[u8; 32]>, &'static str> {
    let mut pins = Vec::new();
    for raw in query.get_all_any(&["pinSHA256", "pinsha256", "pcs"]) {
        for item in common::split_csv(raw) {
            pins.push(parse_sha256_pin(&item)?);
        }
    }
    Ok(pins)
}

/// Parses TLS query options. When `default_enabled` is true (such as `trojan://`), TLS stays on
/// unless `security=none` is explicitly requested.
pub(crate) fn parse_tls_query(
    query: &QueryParams,
    default_enabled: bool,
) -> Result<Option<TlsOptions>, &'static str> {
    parse_tls_query_with_security(query, default_enabled, query.get("security"))
}

/// Parses TLS query options using an explicit `security` override (used by `vmess://` query links
/// where `security` may instead carry a VMess payload cipher).
pub(crate) fn parse_tls_query_with_security(
    query: &QueryParams,
    default_enabled: bool,
    security_raw: Option<&str>,
) -> Result<Option<TlsOptions>, &'static str> {
    let security = security_raw.map(str::to_ascii_lowercase);
    let enabled = match security.as_deref() {
        Some("none") => false,
        Some("tls" | "reality") => true,
        Some(_) => return Err("unsupported TLS security value"),
        None => default_enabled,
    };

    let server_name = query.get_any(&["sni", "peer"]).map(str::to_owned);
    let utls_fingerprint = query.get("fp").map(str::to_owned);
    let alpn = query.get("alpn").map_or_default(common::split_csv);
    let insecure = query
        .get_bool_any(&["insecure", "allowInsecure", "allow_insecure"])?
        .unwrap_or(false);
    let pinned_cert_sha256 = parse_pin_list(query)?;
    let ech = query.get_base64_any(&["ech"]).map(|raw| EchOptions {
        config_base64: ech_pem_to_base64(&raw).or(Some(raw)),
        query_server_name: None,
    });

    let reality = if security.as_deref() == Some("reality") || query.get("pbk").is_some() {
        if security.as_deref() == Some("none") {
            return Err("reality pbk parameter conflicts with security=none");
        }
        let public_key = query
            .get_base64_any(&["pbk"])
            .ok_or("reality security requires pbk parameter")?;
        Some(RealityOptions {
            public_key,
            short_id: query.get("sid").map(str::to_owned),
            spider_x: query.get("spx").map(str::to_owned),
        })
    } else {
        None
    };

    if !enabled
        && server_name.is_none()
        && utls_fingerprint.is_none()
        && alpn.is_empty()
        && !insecure
        && pinned_cert_sha256.is_empty()
        && reality.is_none()
        && ech.is_none()
    {
        return Ok(None);
    }

    Ok(Some(TlsOptions {
        enabled,
        server_name,
        insecure,
        alpn,
        pinned_cert_sha256,
        client_identity: None,
        ca_certificate_pem: Vec::new(),
        utls_fingerprint,
        reality,
        ech,
    }))
}

/// Parses TLS options for mandatory-TLS schemes, rejecting explicit `security=none`.
pub(crate) fn parse_mandatory_tls_query(query: &QueryParams) -> Result<TlsOptions, &'static str> {
    if query
        .get("security")
        .is_some_and(|val| val.eq_ignore_ascii_case("none"))
    {
        return Err("security=none is not valid for mandatory-TLS scheme");
    }
    let mut tls = parse_tls_query(query, true)?.unwrap_or_default();
    tls.enabled = true;
    Ok(tls)
}

/// Emits TLS query parameters, recording warnings for fields unrepresentable in share URIs.
pub(crate) fn emit_tls_query(
    tls: Option<&TlsOptions>,
    emit_explicit_none: bool,
    tag: &str,
    builder: &mut QueryBuilder,
    warnings: &mut Vec<String>,
) {
    let Some(opts) = tls else {
        if emit_explicit_none {
            builder.push("security", "none");
        }
        return;
    };

    if opts.client_identity.is_some() {
        warnings.push(format!(
            "node \"{tag}\": omitted mTLS client_identity not representable in URI"
        ));
    }
    if !opts.ca_certificate_pem.is_empty() {
        warnings.push(format!(
            "node \"{tag}\": omitted custom ca_certificate_pem not representable in URI"
        ));
    }

    if !opts.enabled {
        if emit_explicit_none {
            builder.push("security", "none");
        }
        return;
    }

    if opts.reality.is_some() {
        builder.push("security", "reality");
    } else {
        builder.push("security", "tls");
    }
    emit_tls_common_fields(opts, tag, builder, warnings);
}

/// Emits SNI, fingerprint, ALPN, insecure, pins, REALITY, and ECH parameters without `security=`.
pub(crate) fn emit_tls_common_fields(
    opts: &TlsOptions,
    tag: &str,
    builder: &mut QueryBuilder,
    warnings: &mut Vec<String>,
) {
    builder.push_opt("sni", opts.server_name.as_deref());
    builder.push_opt("fp", opts.utls_fingerprint.as_deref());
    if !opts.alpn.is_empty() {
        builder.push("alpn", opts.alpn.join(","));
    }
    builder.push_bool_flag("insecure", opts.insecure);
    push_sha256_pins(opts, builder);
    if let Some(reality) = &opts.reality {
        builder.push("pbk", &reality.public_key);
        builder.push_opt("sid", reality.short_id.as_deref());
        builder.push_opt("spx", reality.spider_x.as_deref());
    }
    if let Some(ech) = &opts.ech {
        builder.push_opt("ech", ech.config_base64.as_deref());
        if ech.query_server_name.is_some() {
            warnings.push(format!(
                "node \"{tag}\": omitted ech.query_server_name not representable in URI"
            ));
        }
    }
}

/// Appends `pinSHA256` when `opts.pinned_cert_sha256` is non-empty.
pub(crate) fn push_sha256_pins(opts: &TlsOptions, builder: &mut QueryBuilder) {
    if !opts.pinned_cert_sha256.is_empty() {
        let pins: Vec<String> = opts
            .pinned_cert_sha256
            .iter()
            .map(format_sha256_hex)
            .collect();
        builder.push("pinSHA256", pins.join(","));
    }
}

/// Parses transport query parameters (`type`, `path`, `host`, `serviceName`, `mode`, `extra`,
/// `headerType`, `seed`).
pub(crate) fn parse_transport_query(
    query: &QueryParams,
) -> Result<Option<Transport>, &'static str> {
    let kind = query
        .get("type")
        .map_or_else(|| "tcp".to_owned(), str::to_ascii_lowercase);
    let path = query.get("path").map(str::to_owned);
    let host = query.get("host").map(str::to_owned);
    let header_type = query.get("headerType").map(str::to_ascii_lowercase);

    match kind.as_str() {
        "tcp" | "raw" => {
            if header_type.as_deref() == Some("http") {
                let mut headers = BTreeMap::new();
                if let Some(h) = host {
                    headers.insert("Host".to_owned(), common::split_csv(&h));
                }
                let paths = path.map_or_default(|p| common::split_csv(&p));
                Ok(Some(Transport::RawHttp(Http1Transport {
                    method: None,
                    paths,
                    headers,
                })))
            } else {
                Ok(None)
            }
        }
        "http" | "h2" => Ok(Some(Transport::H2(H2Transport {
            hosts: host.map_or_default(|h| common::split_csv(&h)),
            path,
        }))),
        "ws" => {
            let mut headers = BTreeMap::new();
            if let Some(h) = host {
                headers.insert("Host".to_owned(), h);
            }
            Ok(Some(Transport::Ws(WsTransport {
                path,
                headers,
                max_early_data: None,
                early_data_header_name: None,
            })))
        }
        "httpupgrade" => {
            let mut headers = BTreeMap::new();
            if let Some(h) = host {
                headers.insert("Host".to_owned(), h);
            }
            Ok(Some(Transport::HttpUpgrade(HttpUpgradeTransport {
                path,
                headers,
                fast_open: None,
            })))
        }
        "grpc" => {
            let multi_mode = match query.get("mode").map(str::to_ascii_lowercase).as_deref() {
                Some("multi") => Some(true),
                Some("gun") => Some(false),
                Some(_) => return Err("unsupported grpc mode"),
                None => None,
            };
            Ok(Some(Transport::Grpc(GrpcTransport {
                service_name: query.get("serviceName").map(str::to_owned),
                authority: query.get("authority").map(str::to_owned).or(host),
                multi_mode,
            })))
        }
        "xhttp" | "splithttp" => {
            let mut xhttp = XhttpTransport {
                path,
                host,
                ..XhttpTransport::default()
            };
            if let Some(mode_raw) = query.get("mode") {
                xhttp.mode =
                    Some(XhttpMode::from_str(mode_raw).map_err(|_err| "unsupported xhttp mode")?);
            }
            if let Some(extra_raw) = query.get("extra") {
                apply_xhttp_extra(&mut xhttp, extra_raw)?;
            }
            Ok(Some(Transport::Xhttp(Box::new(xhttp))))
        }
        "kcp" | "mkcp" => {
            let header = match header_type.as_deref() {
                Some("none") | None => None,
                Some(name) => Some(parse_mkcp_header(name)?),
            };
            Ok(Some(Transport::Mkcp(MkcpTransport {
                header,
                seed: query.get("seed").map(str::to_owned),
                ..MkcpTransport::default()
            })))
        }
        _ => Err("unsupported transport type"),
    }
}

/// Parses an mKCP packet header camouflage identifier.
pub(crate) fn parse_mkcp_header(raw: &str) -> Result<MkcpHeader, &'static str> {
    match raw.to_ascii_lowercase().as_str() {
        "srtp" => Ok(MkcpHeader::Srtp),
        "utp" => Ok(MkcpHeader::Utp),
        "wechat-video" | "wechat" => Ok(MkcpHeader::WechatVideo),
        "dtls" => Ok(MkcpHeader::Dtls),
        "wireguard" => Ok(MkcpHeader::Wireguard),
        "dns" => Ok(MkcpHeader::Dns),
        _ => Err("unsupported mKCP headerType"),
    }
}

/// Emits transport query parameters, warning about fields unrepresentable in share URIs.
pub(crate) fn emit_transport_query(
    transport: Option<&Transport>,
    emit_default_tcp: bool,
    tag: &str,
    builder: &mut QueryBuilder,
    warnings: &mut Vec<String>,
) {
    let Some(tr) = transport else {
        if emit_default_tcp {
            builder.push("type", "tcp");
        }
        return;
    };

    match tr {
        Transport::RawHttp(http) => {
            builder.push("type", "tcp");
            builder.push("headerType", "http");
            if !http.paths.is_empty() {
                builder.push("path", http.paths.join(","));
            }
            if let Some(hosts) = find_header_ci_vec(&http.headers, "host")
                && !hosts.is_empty()
            {
                builder.push("host", hosts.join(","));
            }
            if http.method.is_some() || http.headers.keys().any(|k| !k.eq_ignore_ascii_case("host"))
            {
                warnings.push(format!(
                    "node \"{tag}\": omitted extra HTTP/1.1 transport method/headers in URI"
                ));
            }
        }
        Transport::H2(h2) => {
            builder.push("type", "http");
            builder.push_opt("path", h2.path.as_deref());
            if !h2.hosts.is_empty() {
                builder.push("host", h2.hosts.join(","));
            }
        }
        Transport::Ws(ws) => {
            builder.push("type", "ws");
            builder.push_opt("path", ws.path.as_deref());
            builder.push_opt("host", find_header_ci(&ws.headers, "host"));
            if ws.max_early_data.is_some()
                || ws.early_data_header_name.is_some()
                || ws.headers.keys().any(|k| !k.eq_ignore_ascii_case("host"))
            {
                warnings.push(format!(
                    "node \"{tag}\": omitted extra WebSocket headers/early-data options in URI"
                ));
            }
        }
        Transport::HttpUpgrade(up) => {
            builder.push("type", "httpupgrade");
            builder.push_opt("path", up.path.as_deref());
            builder.push_opt("host", find_header_ci(&up.headers, "host"));
            if up.fast_open.is_some() || up.headers.keys().any(|k| !k.eq_ignore_ascii_case("host"))
            {
                warnings.push(format!(
                    "node \"{tag}\": omitted extra HTTPUpgrade headers/fast_open options in URI"
                ));
            }
        }
        Transport::Grpc(grpc) => {
            builder.push("type", "grpc");
            builder.push_opt("serviceName", grpc.service_name.as_deref());
            builder.push_opt("authority", grpc.authority.as_deref());
            if let Some(multi) = grpc.multi_mode {
                builder.push("mode", if multi { "multi" } else { "gun" });
            }
        }
        Transport::Xhttp(xhttp) => {
            builder.push("type", "xhttp");
            builder.push_opt("path", xhttp.path.as_deref());
            builder.push_opt("host", xhttp.host.as_deref());
            if let Some(mode) = xhttp.mode {
                builder.push("mode", mode.as_str());
            }
            if let Some(extra) = serialize_xhttp_extra(xhttp) {
                builder.push("extra", extra);
            }
            if xhttp.download_settings.is_some() {
                warnings.push(format!(
                    "node \"{tag}\": omitted XHTTP download_settings not representable in URI"
                ));
            }
        }
        Transport::Mkcp(kcp) => {
            builder.push("type", "kcp");
            if let Some(header) = kcp.header {
                builder.push("headerType", header.as_clash_str());
            }
            builder.push_opt("seed", kcp.seed.as_deref());
            if kcp.mtu.is_some()
                || kcp.tti.is_some()
                || kcp.uplink_capacity.is_some()
                || kcp.downlink_capacity.is_some()
                || kcp.congestion.is_some()
                || kcp.read_buffer.is_some()
                || kcp.write_buffer.is_some()
            {
                warnings.push(format!(
                    "node \"{tag}\": omitted extended mKCP tuning options in URI"
                ));
            }
        }
    }
}

/// Finds a header value case-insensitively inside a single-value header map.
pub(crate) fn find_header_ci<'a>(
    headers: &'a BTreeMap<String, String>,
    key: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

/// Finds a header value list case-insensitively inside a multi-value header map.
pub(crate) fn find_header_ci_vec<'a>(
    headers: &'a BTreeMap<String, Vec<String>>,
    key: &str,
) -> Option<&'a [String]> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_slice())
}

fn parse_range_or_int(val: &Value) -> Option<RangeOrInt> {
    if let Some(n) = val.as_u64() {
        return Some(RangeOrInt::Int(n));
    }
    val.as_str().map(|s| RangeOrInt::Range(s.to_owned()))
}

fn range_or_int_to_value(val: &RangeOrInt) -> Value {
    match val {
        RangeOrInt::Int(n) => Value::Number((*n).into()),
        RangeOrInt::Range(s) => Value::String(s.clone()),
    }
}

/// Applies bounded JSON `extra` settings onto an [`XhttpTransport`].
pub(crate) fn apply_xhttp_extra(
    xhttp: &mut XhttpTransport,
    extra_raw: &str,
) -> Result<(), &'static str> {
    let value = json::parse_json(extra_raw).map_err(|_err| "invalid xhttp extra JSON")?;
    let map = value
        .as_object()
        .ok_or("xhttp extra must be a JSON object")?;

    if let Some(headers) = map.get("headers").and_then(Value::as_object) {
        for (k, v) in headers {
            if let Some(s) = v.as_str() {
                xhttp.headers.insert(k.clone(), s.to_owned());
            }
        }
    }
    xhttp.no_grpc_header = map.get("noGRPCHeader").and_then(Value::as_bool);
    xhttp.x_padding_bytes = map.get("xPaddingBytes").and_then(parse_range_or_int);
    xhttp.x_padding_obfs_mode = map.get("xPaddingObfsMode").and_then(Value::as_bool);
    xhttp.x_padding_key = map
        .get("xPaddingKey")
        .and_then(Value::as_str)
        .map(str::to_owned);
    xhttp.x_padding_header = map
        .get("xPaddingHeader")
        .and_then(Value::as_str)
        .map(str::to_owned);
    xhttp.x_padding_placement = map
        .get("xPaddingPlacement")
        .and_then(Value::as_str)
        .map(str::to_owned);
    xhttp.x_padding_method = map
        .get("xPaddingMethod")
        .and_then(Value::as_str)
        .map(str::to_owned);
    xhttp.uplink_http_method = map
        .get("uplinkHTTPMethod")
        .and_then(Value::as_str)
        .map(str::to_owned);
    xhttp.session_placement = map
        .get("sessionPlacement")
        .and_then(Value::as_str)
        .map(str::to_owned);
    xhttp.session_key = map
        .get("sessionKey")
        .and_then(Value::as_str)
        .map(str::to_owned);
    xhttp.seq_placement = map
        .get("seqPlacement")
        .and_then(Value::as_str)
        .map(str::to_owned);
    xhttp.seq_key = map.get("seqKey").and_then(Value::as_str).map(str::to_owned);
    xhttp.uplink_data_placement = map
        .get("uplinkDataPlacement")
        .and_then(Value::as_str)
        .map(str::to_owned);
    xhttp.uplink_data_key = map
        .get("uplinkDataKey")
        .and_then(Value::as_str)
        .map(str::to_owned);
    xhttp.uplink_chunk_size = map.get("uplinkChunkSize").and_then(Value::as_u64);
    xhttp.sc_max_each_post_bytes = map.get("scMaxEachPostBytes").and_then(parse_range_or_int);
    xhttp.sc_min_posts_interval_ms = map.get("scMinPostsIntervalMs").and_then(parse_range_or_int);

    if let Some(xmux) = map.get("xmux").and_then(Value::as_object) {
        xhttp.reuse_settings = Some(XhttpReuseSettings {
            max_concurrency: xmux.get("maxConcurrency").and_then(parse_range_or_int),
            max_connections: xmux.get("maxConnections").and_then(parse_range_or_int),
            c_max_reuse_times: xmux.get("cMaxReuseTimes").and_then(parse_range_or_int),
            h_max_request_times: xmux.get("hMaxRequestTimes").and_then(parse_range_or_int),
            h_max_reusable_secs: xmux.get("hMaxReusableSecs").and_then(parse_range_or_int),
            h_keep_alive_period: xmux.get("hKeepAlivePeriod").and_then(Value::as_i64),
        });
    }

    Ok(())
}

/// Serializes populated XHTTP extra fields into compact JSON.
pub(crate) fn serialize_xhttp_extra(xhttp: &XhttpTransport) -> Option<String> {
    let mut map = Map::new();
    if !xhttp.headers.is_empty() {
        let mut headers = Map::new();
        for (k, v) in &xhttp.headers {
            headers.insert(k.clone(), Value::String(v.clone()));
        }
        map.insert("headers".to_owned(), Value::Object(headers));
    }
    insert_bool(&mut map, "noGRPCHeader", xhttp.no_grpc_header);
    insert_range(&mut map, "xPaddingBytes", xhttp.x_padding_bytes.as_ref());
    insert_bool(&mut map, "xPaddingObfsMode", xhttp.x_padding_obfs_mode);
    insert_str(&mut map, "xPaddingKey", xhttp.x_padding_key.as_deref());
    insert_str(
        &mut map,
        "xPaddingHeader",
        xhttp.x_padding_header.as_deref(),
    );
    insert_str(
        &mut map,
        "xPaddingPlacement",
        xhttp.x_padding_placement.as_deref(),
    );
    insert_str(
        &mut map,
        "xPaddingMethod",
        xhttp.x_padding_method.as_deref(),
    );
    insert_str(
        &mut map,
        "uplinkHTTPMethod",
        xhttp.uplink_http_method.as_deref(),
    );
    insert_str(
        &mut map,
        "sessionPlacement",
        xhttp.session_placement.as_deref(),
    );
    insert_str(&mut map, "sessionKey", xhttp.session_key.as_deref());
    insert_str(&mut map, "seqPlacement", xhttp.seq_placement.as_deref());
    insert_str(&mut map, "seqKey", xhttp.seq_key.as_deref());
    insert_str(
        &mut map,
        "uplinkDataPlacement",
        xhttp.uplink_data_placement.as_deref(),
    );
    insert_str(&mut map, "uplinkDataKey", xhttp.uplink_data_key.as_deref());
    if let Some(size) = xhttp.uplink_chunk_size {
        map.insert("uplinkChunkSize".to_owned(), Value::Number(size.into()));
    }
    insert_range(
        &mut map,
        "scMaxEachPostBytes",
        xhttp.sc_max_each_post_bytes.as_ref(),
    );
    insert_range(
        &mut map,
        "scMinPostsIntervalMs",
        xhttp.sc_min_posts_interval_ms.as_ref(),
    );
    if let Some(xmux) = &xhttp.reuse_settings {
        let mut xmux_map = Map::new();
        insert_range(
            &mut xmux_map,
            "maxConcurrency",
            xmux.max_concurrency.as_ref(),
        );
        insert_range(
            &mut xmux_map,
            "maxConnections",
            xmux.max_connections.as_ref(),
        );
        insert_range(
            &mut xmux_map,
            "cMaxReuseTimes",
            xmux.c_max_reuse_times.as_ref(),
        );
        insert_range(
            &mut xmux_map,
            "hMaxRequestTimes",
            xmux.h_max_request_times.as_ref(),
        );
        insert_range(
            &mut xmux_map,
            "hMaxReusableSecs",
            xmux.h_max_reusable_secs.as_ref(),
        );
        if let Some(period) = xmux.h_keep_alive_period {
            xmux_map.insert("hKeepAlivePeriod".to_owned(), Value::Number(period.into()));
        }
        if !xmux_map.is_empty() {
            map.insert("xmux".to_owned(), Value::Object(xmux_map));
        }
    }

    if map.is_empty() {
        return None;
    }
    serde_json::to_string(&Value::Object(map)).ok()
}

fn insert_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(val) = value {
        map.insert(key.to_owned(), Value::String(val.to_owned()));
    }
}

fn insert_bool(map: &mut Map<String, Value>, key: &str, value: Option<bool>) {
    if let Some(val) = value {
        map.insert(key.to_owned(), Value::Bool(val));
    }
}

fn insert_range(map: &mut Map<String, Value>, key: &str, value: Option<&RangeOrInt>) {
    if let Some(val) = value {
        map.insert(key.to_owned(), range_or_int_to_value(val));
    }
}
