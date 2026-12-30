//! Xray `streamSettings`, TLS/REALITY, `sockopt`, `finalmask`, and `mux` codecs.

use std::str::FromStr as _;

use serde_json::{Map, Value};

use crate::formats::xray::common;
use crate::ir::{
    ClientTlsIdentity, DialOptions, EchOptions, GrpcTransport, Http1Transport,
    HttpUpgradeTransport, MkcpHeader, MkcpTransport, MultiplexOptions, RealityOptions, TlsOptions,
    Transport, WsTransport, XhttpDownloadSettings, XhttpMode, XhttpReuseSettings, XhttpTransport,
};
use crate::wire::helpers::{self, FieldError};

/// Parsed Xray `streamSettings` fields decoupled from the protocol payload.
#[derive(Debug, Default)]
pub(super) struct ParsedStream {
    pub(super) transport: Option<Transport>,
    pub(super) tls: Option<TlsOptions>,
    pub(super) hysteria_version: Option<u32>,
    pub(super) hysteria_auth: Option<String>,
    pub(super) explicit_no_security: bool,
    pub(super) salamander_password: Option<String>,
    pub(super) masque: ParsedMasqueStream,
}

#[derive(Debug, Default)]
pub(super) struct ParsedMasqueStream {
    pub(super) host: Option<String>,
    pub(super) uri: Option<String>,
    pub(super) private_key: Option<String>,
    pub(super) public_key: Option<String>,
    pub(super) ipv4: Option<String>,
    pub(super) ipv6: Option<String>,
    pub(super) mtu: Option<u32>,
    pub(super) network: Option<String>,
}

pub(super) fn parse_stream_settings(
    map: &Map<String, Value>,
    tag: &str,
    dial: &mut DialOptions,
    warnings: &mut Vec<String>,
) -> Result<ParsedStream, FieldError> {
    let mut out = ParsedStream::default();

    if let Some(sockopt) = helpers::optional_object(map, "sockopt", "streamSettings.sockopt")? {
        parse_sockopt(sockopt, dial)?;
    }

    let method = common::optional_non_empty_str(map, "method", "streamSettings.method")?.or(
        common::optional_non_empty_str(map, "network", "streamSettings.network")?,
    );

    let udp_masks = helpers::optional_object(map, "finalmask", "streamSettings.finalmask")?
        .and_then(|fm| fm.get("udp"))
        .and_then(Value::as_array)
        .map(Vec::as_slice);
    out.salamander_password = extract_salamander_password(udp_masks);
    parse_transport_layer(method, map, udp_masks, tag, warnings, &mut out)?;

    out.explicit_no_security =
        common::optional_non_empty_str(map, "security", "streamSettings.security")? == Some("none");
    out.tls = parse_security(map, tag, warnings)?;
    Ok(out)
}

fn extract_salamander_password(udp_masks: Option<&[Value]>) -> Option<String> {
    let masks = udp_masks?;
    for mask in masks {
        if let Some(obj) = mask.as_object()
            && obj.get("type").and_then(Value::as_str) == Some("salamander")
            && let Some(password) = obj
                .get("settings")
                .and_then(Value::as_object)
                .and_then(|s| s.get("password"))
                .and_then(Value::as_str)
                .and_then(common::non_empty_str)
        {
            return Some(password.to_owned());
        }
    }
    None
}

fn parse_transport_layer(
    method: Option<&str>,
    map: &Map<String, Value>,
    udp_masks: Option<&[Value]>,
    tag: &str,
    warnings: &mut Vec<String>,
    out: &mut ParsedStream,
) -> Result<(), FieldError> {
    match method {
        None | Some("raw" | "tcp") => {
            let settings =
                helpers::optional_object(map, "rawSettings", "streamSettings.rawSettings")?.or(
                    helpers::optional_object(map, "tcpSettings", "streamSettings.tcpSettings")?,
                );
            if let Some(raw) = settings {
                out.transport = parse_raw_http(raw)?;
            }
        }
        Some("ws" | "websocket") => {
            let ws = helpers::optional_object(map, "wsSettings", "streamSettings.wsSettings")?;
            out.transport = Some(Transport::Ws(parse_ws(ws)?));
        }
        Some("grpc") => {
            let grpc =
                helpers::optional_object(map, "grpcSettings", "streamSettings.grpcSettings")?;
            out.transport = Some(Transport::Grpc(parse_grpc(grpc)?));
        }
        Some("httpupgrade") => {
            let hu = helpers::optional_object(
                map,
                "httpupgradeSettings",
                "streamSettings.httpupgradeSettings",
            )?;
            out.transport = Some(Transport::HttpUpgrade(parse_httpupgrade(hu)?));
        }
        Some("xhttp" | "splithttp") => {
            let xhttp =
                helpers::optional_object(map, "xhttpSettings", "streamSettings.xhttpSettings")?.or(
                    helpers::optional_object(
                        map,
                        "splithttpSettings",
                        "streamSettings.splithttpSettings",
                    )?,
                );
            let parsed = parse_xhttp(xhttp, tag, warnings)?;
            out.transport = Some(Transport::Xhttp(Box::new(parsed)));
        }
        Some("kcp" | "mkcp") => {
            let kcp = helpers::optional_object(map, "kcpSettings", "streamSettings.kcpSettings")?;
            out.transport = Some(Transport::Mkcp(parse_mkcp(kcp, udp_masks)?));
        }
        Some("hysteria") => {
            if let Some(hy) = helpers::optional_object(
                map,
                "hysteriaSettings",
                "streamSettings.hysteriaSettings",
            )? {
                out.hysteria_version = helpers::optional_u32(
                    hy,
                    "version",
                    "streamSettings.hysteriaSettings.version",
                )?;
                out.hysteria_auth = common::optional_non_empty_str(
                    hy,
                    "auth",
                    "streamSettings.hysteriaSettings.auth",
                )?
                .map(str::to_owned);
            }
        }
        Some("masque") => {
            if let Some(ms) =
                helpers::optional_object(map, "masqueSettings", "streamSettings.masqueSettings")?
            {
                parse_masque_stream(ms, &mut out.masque)?;
            }
        }
        Some("h2" | "http") => {
            let h2 = helpers::optional_object(map, "httpSettings", "streamSettings.httpSettings")?;
            let (hosts, path) = if let Some(obj) = h2 {
                (
                    helpers::optional_string_array(
                        obj,
                        "host",
                        "streamSettings.httpSettings.host",
                    )?
                    .unwrap_or_default(),
                    common::optional_non_empty_str(
                        obj,
                        "path",
                        "streamSettings.httpSettings.path",
                    )?
                    .map(str::to_owned),
                )
            } else {
                (Vec::new(), None)
            };
            out.transport = Some(Transport::H2(crate::ir::H2Transport { hosts, path }));
        }
        Some(other) => {
            return Err(FieldError::field(
                "streamSettings.method",
                format!("unsupported Xray transport \"{other}\""),
            ));
        }
    }
    Ok(())
}

fn parse_sockopt(sockopt: &Map<String, Value>, dial: &mut DialOptions) -> Result<(), FieldError> {
    if let Some(proxy) = common::optional_non_empty_str(
        sockopt,
        "dialerProxy",
        "streamSettings.sockopt.dialerProxy",
    )? {
        dial.detour = Some(proxy.to_owned());
    }
    if let Some(iface) =
        common::optional_non_empty_str(sockopt, "interface", "streamSettings.sockopt.interface")?
    {
        dial.bind_interface = Some(iface.to_owned());
    }
    if let Some(mark) = helpers::optional_u32(sockopt, "mark", "streamSettings.sockopt.mark")? {
        dial.routing_mark = Some(mark);
    }
    if let Some(tfo) =
        helpers::optional_bool(sockopt, "tcpFastOpen", "streamSettings.sockopt.tcpFastOpen")?
    {
        dial.tcp_fast_open = Some(tfo);
    }
    if let Some(mptcp) =
        helpers::optional_bool(sockopt, "tcpMptcp", "streamSettings.sockopt.tcpMptcp")?
    {
        dial.tcp_multi_path = Some(mptcp);
    }
    if let Some(strategy) = common::optional_non_empty_str(
        sockopt,
        "domainStrategy",
        "streamSettings.sockopt.domainStrategy",
    )? {
        dial.ip_version = common::parse_ip_strategy(strategy)?;
    }
    Ok(())
}

fn parse_raw_http(raw: &Map<String, Value>) -> Result<Option<Transport>, FieldError> {
    let Some(header) = helpers::optional_object(raw, "header", "rawSettings.header")? else {
        return Ok(None);
    };
    if helpers::optional_str(header, "type", "rawSettings.header.type")? != Some("http") {
        return Ok(None);
    }
    let Some(req) = helpers::optional_object(header, "request", "rawSettings.header.request")?
    else {
        return Ok(Some(Transport::RawHttp(Http1Transport::default())));
    };
    let method =
        common::optional_non_empty_str(req, "method", "rawSettings.header.request.method")?
            .map(str::to_owned);
    let paths = common::parse_string_or_vec(req, "path", "rawSettings.header.request.path")?;
    let headers = common::parse_string_or_vec_header_map(
        req,
        "headers",
        "rawSettings.header.request.headers",
    )?;
    Ok(Some(Transport::RawHttp(Http1Transport {
        method,
        paths,
        headers,
    })))
}

fn parse_ws(ws: Option<&Map<String, Value>>) -> Result<WsTransport, FieldError> {
    let Some(ws) = ws else {
        return Ok(WsTransport::default());
    };
    let path = common::optional_non_empty_str(ws, "path", "wsSettings.path")?.map(str::to_owned);
    let mut headers = helpers::optional_string_btree_map(ws, "headers", "wsSettings.headers")?
        .unwrap_or_default();
    if let Some(host) = common::optional_non_empty_str(ws, "host", "wsSettings.host")?
        && !common::has_header_case_insensitive(&headers, "host")
    {
        headers.insert("Host".to_owned(), host.to_owned());
    }
    Ok(WsTransport {
        path,
        headers,
        max_early_data: None,
        early_data_header_name: None,
    })
}

fn parse_grpc(grpc: Option<&Map<String, Value>>) -> Result<GrpcTransport, FieldError> {
    let Some(grpc) = grpc else {
        return Ok(GrpcTransport::default());
    };
    Ok(GrpcTransport {
        service_name: common::optional_non_empty_str(
            grpc,
            "serviceName",
            "grpcSettings.serviceName",
        )?
        .map(str::to_owned),
        authority: common::optional_non_empty_str(grpc, "authority", "grpcSettings.authority")?
            .map(str::to_owned),
        multi_mode: helpers::optional_bool(grpc, "multiMode", "grpcSettings.multiMode")?,
    })
}

fn parse_httpupgrade(hu: Option<&Map<String, Value>>) -> Result<HttpUpgradeTransport, FieldError> {
    let Some(hu) = hu else {
        return Ok(HttpUpgradeTransport::default());
    };
    let path =
        common::optional_non_empty_str(hu, "path", "httpupgradeSettings.path")?.map(str::to_owned);
    let mut headers =
        helpers::optional_string_btree_map(hu, "headers", "httpupgradeSettings.headers")?
            .unwrap_or_default();
    if let Some(host) = common::optional_non_empty_str(hu, "host", "httpupgradeSettings.host")?
        && !common::has_header_case_insensitive(&headers, "host")
    {
        headers.insert("Host".to_owned(), host.to_owned());
    }
    Ok(HttpUpgradeTransport {
        path,
        headers,
        fast_open: None,
    })
}

fn parse_xhttp(
    xhttp: Option<&Map<String, Value>>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<XhttpTransport, FieldError> {
    let Some(obj) = xhttp else {
        return Ok(XhttpTransport::default());
    };
    let mut out = XhttpTransport {
        mode: common::optional_non_empty_str(obj, "mode", "xhttpSettings.mode")?
            .map(XhttpMode::from_str)
            .transpose()
            .map_err(|msg| FieldError::field("xhttpSettings.mode", msg))?,
        host: common::optional_non_empty_str(obj, "host", "xhttpSettings.host")?.map(str::to_owned),
        path: common::optional_non_empty_str(obj, "path", "xhttpSettings.path")?.map(str::to_owned),
        ..XhttpTransport::default()
    };

    // Upstream Xray permits advanced XHTTP options directly inside xhttpSettings or nested under extra.
    parse_xhttp_extra(obj, &mut out, tag, warnings)?;
    if let Some(extra) = helpers::optional_object(obj, "extra", "xhttpSettings.extra")? {
        parse_xhttp_extra(extra, &mut out, tag, warnings)?;
    }

    Ok(out)
}

fn set_if_some<T>(slot: &mut Option<T>, value: Option<T>) {
    if let Some(val) = value {
        *slot = Some(val);
    }
}

fn parse_xhttp_padding(
    extra: &Map<String, Value>,
    out: &mut XhttpTransport,
) -> Result<(), FieldError> {
    set_if_some(
        &mut out.x_padding_bytes,
        common::optional_range_or_int(extra, "xPaddingBytes", "xhttpSettings.extra.xPaddingBytes")?,
    );
    set_if_some(
        &mut out.x_padding_obfs_mode,
        helpers::optional_bool(
            extra,
            "xPaddingObfsMode",
            "xhttpSettings.extra.xPaddingObfsMode",
        )?,
    );
    set_if_some(
        &mut out.x_padding_key,
        common::optional_non_empty_str(extra, "xPaddingKey", "xhttpSettings.extra.xPaddingKey")?
            .map(str::to_owned),
    );
    set_if_some(
        &mut out.x_padding_header,
        common::optional_non_empty_str(
            extra,
            "xPaddingHeader",
            "xhttpSettings.extra.xPaddingHeader",
        )?
        .map(str::to_owned),
    );
    set_if_some(
        &mut out.x_padding_placement,
        common::optional_non_empty_str(
            extra,
            "xPaddingPlacement",
            "xhttpSettings.extra.xPaddingPlacement",
        )?
        .map(str::to_owned),
    );
    set_if_some(
        &mut out.x_padding_method,
        common::optional_non_empty_str(
            extra,
            "xPaddingMethod",
            "xhttpSettings.extra.xPaddingMethod",
        )?
        .map(str::to_owned),
    );
    Ok(())
}

fn parse_xhttp_extra(
    extra: &Map<String, Value>,
    out: &mut XhttpTransport,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<(), FieldError> {
    if let Some(headers) =
        helpers::optional_string_btree_map(extra, "headers", "xhttpSettings.extra.headers")?
    {
        out.headers = headers;
    }
    set_if_some(
        &mut out.no_grpc_header,
        helpers::optional_bool(extra, "noGRPCHeader", "xhttpSettings.extra.noGRPCHeader")?,
    );
    parse_xhttp_padding(extra, out)?;
    set_if_some(
        &mut out.uplink_http_method,
        common::optional_non_empty_str(
            extra,
            "uplinkHTTPMethod",
            "xhttpSettings.extra.uplinkHTTPMethod",
        )?
        .map(str::to_owned),
    );
    set_if_some(
        &mut out.session_placement,
        common::optional_non_empty_str(
            extra,
            "sessionPlacement",
            "xhttpSettings.extra.sessionPlacement",
        )?
        .map(str::to_owned),
    );
    set_if_some(
        &mut out.session_key,
        common::optional_non_empty_str(extra, "sessionKey", "xhttpSettings.extra.sessionKey")?
            .map(str::to_owned),
    );
    set_if_some(
        &mut out.seq_placement,
        common::optional_non_empty_str(extra, "seqPlacement", "xhttpSettings.extra.seqPlacement")?
            .map(str::to_owned),
    );
    set_if_some(
        &mut out.seq_key,
        common::optional_non_empty_str(extra, "seqKey", "xhttpSettings.extra.seqKey")?
            .map(str::to_owned),
    );
    set_if_some(
        &mut out.uplink_data_placement,
        common::optional_non_empty_str(
            extra,
            "uplinkDataPlacement",
            "xhttpSettings.extra.uplinkDataPlacement",
        )?
        .map(str::to_owned),
    );
    set_if_some(
        &mut out.uplink_data_key,
        common::optional_non_empty_str(
            extra,
            "uplinkDataKey",
            "xhttpSettings.extra.uplinkDataKey",
        )?
        .map(str::to_owned),
    );
    set_if_some(
        &mut out.uplink_chunk_size,
        parse_uplink_chunk_size(extra, tag, warnings)?,
    );
    set_if_some(
        &mut out.sc_max_each_post_bytes,
        common::optional_range_or_int(
            extra,
            "scMaxEachPostBytes",
            "xhttpSettings.extra.scMaxEachPostBytes",
        )?,
    );
    set_if_some(
        &mut out.sc_min_posts_interval_ms,
        common::optional_range_or_int(
            extra,
            "scMinPostsIntervalMs",
            "xhttpSettings.extra.scMinPostsIntervalMs",
        )?,
    );
    if let Some(xmux) = helpers::optional_object(extra, "xmux", "xhttpSettings.extra.xmux")? {
        out.reuse_settings = Some(parse_xmux(xmux, "xhttpSettings.extra.xmux")?);
    }
    if let Some(dl) = helpers::optional_object(
        extra,
        "downloadSettings",
        "xhttpSettings.extra.downloadSettings",
    )? {
        out.download_settings = Some(parse_download_settings(dl, tag, warnings)?);
    }
    Ok(())
}

fn parse_uplink_chunk_size(
    map: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<u64>, FieldError> {
    let Some(value) = map.get("uplinkChunkSize").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match value {
        Value::Number(_) => helpers::parse_u64_exact(value).map(Some).ok_or_else(|| {
            FieldError::field("xhttpSettings.uplinkChunkSize", "expected u64 integer")
        }),
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            Ok(trimmed.parse::<u64>().map_or_else(
                |_| {
                    warnings.push(format!(
                        "xray outbound \"{tag}\": omitting range-valued xhttpSettings.uplinkChunkSize \"{trimmed}\" (IR stores u64)"
                    ));
                    None
                },
                Some,
            ))
        }
        _ => Err(FieldError::field(
            "xhttpSettings.uplinkChunkSize",
            "expected integer or range string",
        )),
    }
}

fn parse_xmux(map: &Map<String, Value>, prefix: &str) -> Result<XhttpReuseSettings, FieldError> {
    Ok(XhttpReuseSettings {
        max_concurrency: common::optional_range_or_int(
            map,
            "maxConcurrency",
            &format!("{prefix}.maxConcurrency"),
        )?,
        max_connections: common::optional_range_or_int(
            map,
            "maxConnections",
            &format!("{prefix}.maxConnections"),
        )?,
        c_max_reuse_times: common::optional_range_or_int(
            map,
            "cMaxReuseTimes",
            &format!("{prefix}.cMaxReuseTimes"),
        )?,
        h_max_request_times: common::optional_range_or_int(
            map,
            "hMaxRequestTimes",
            &format!("{prefix}.hMaxRequestTimes"),
        )?,
        h_max_reusable_secs: common::optional_range_or_int(
            map,
            "hMaxReusableSecs",
            &format!("{prefix}.hMaxReusableSecs"),
        )?,
        h_keep_alive_period: helpers::optional_i64(
            map,
            "hKeepAlivePeriod",
            &format!("{prefix}.hKeepAlivePeriod"),
        )?,
    })
}

fn parse_download_settings(
    map: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<XhttpDownloadSettings, FieldError> {
    let mut dl = XhttpDownloadSettings {
        server: common::optional_non_empty_str(map, "address", "downloadSettings.address")?
            .map(str::to_owned),
        port: helpers::optional_u16_port(map, "port", "downloadSettings.port")?,
        tls: parse_security(map, tag, warnings)?,
        ..XhttpDownloadSettings::default()
    };

    if let Some(nested) =
        helpers::optional_object(map, "xhttpSettings", "downloadSettings.xhttpSettings")?
    {
        dl.host =
            common::optional_non_empty_str(nested, "host", "downloadSettings.xhttpSettings.host")?
                .map(str::to_owned);
        dl.path =
            common::optional_non_empty_str(nested, "path", "downloadSettings.xhttpSettings.path")?
                .map(str::to_owned);
        if let Some(headers) = helpers::optional_string_btree_map(
            nested,
            "headers",
            "downloadSettings.xhttpSettings.headers",
        )? {
            dl.headers = headers;
        }
        if let Some(extra) =
            helpers::optional_object(nested, "extra", "downloadSettings.xhttpSettings.extra")?
        {
            if let Some(headers) = helpers::optional_string_btree_map(
                extra,
                "headers",
                "downloadSettings.xhttpSettings.extra.headers",
            )? {
                dl.headers = headers;
            }
            if let Some(xmux) = helpers::optional_object(
                extra,
                "xmux",
                "downloadSettings.xhttpSettings.extra.xmux",
            )? {
                dl.reuse_settings = Some(parse_xmux(
                    xmux,
                    "downloadSettings.xhttpSettings.extra.xmux",
                )?);
            }
        }
    } else {
        dl.host = common::optional_non_empty_str(map, "host", "downloadSettings.host")?
            .map(str::to_owned);
        dl.path = common::optional_non_empty_str(map, "path", "downloadSettings.path")?
            .map(str::to_owned);
        if let Some(headers) =
            helpers::optional_string_btree_map(map, "headers", "downloadSettings.headers")?
        {
            dl.headers = headers;
        }
        if let Some(xmux) = helpers::optional_object(map, "xmux", "downloadSettings.xmux")? {
            dl.reuse_settings = Some(parse_xmux(xmux, "downloadSettings.xmux")?);
        }
    }

    Ok(dl)
}

fn parse_mkcp(
    kcp: Option<&Map<String, Value>>,
    udp_masks: Option<&[Value]>,
) -> Result<MkcpTransport, FieldError> {
    let mut out = MkcpTransport::default();
    if let Some(obj) = kcp {
        out.mtu = helpers::optional_u32(obj, "mtu", "kcpSettings.mtu")?;
        out.tti = helpers::optional_u32(obj, "tti", "kcpSettings.tti")?;
        out.uplink_capacity =
            helpers::optional_u32(obj, "uplinkCapacity", "kcpSettings.uplinkCapacity")?;
        out.downlink_capacity =
            helpers::optional_u32(obj, "downlinkCapacity", "kcpSettings.downlinkCapacity")?;
        out.congestion = helpers::optional_bool(obj, "congestion", "kcpSettings.congestion")?;
        out.read_buffer =
            helpers::optional_u32(obj, "readBufferSize", "kcpSettings.readBufferSize")?;
        out.write_buffer =
            helpers::optional_u32(obj, "writeBufferSize", "kcpSettings.writeBufferSize")?;
        out.seed =
            common::optional_non_empty_str(obj, "seed", "kcpSettings.seed")?.map(str::to_owned);
        if let Some(header_obj) = helpers::optional_object(obj, "header", "kcpSettings.header")?
            && let Some(kind) =
                common::optional_non_empty_str(header_obj, "type", "kcpSettings.header.type")?
        {
            out.header = common::parse_mkcp_header(kind);
        }
    }

    if let Some(masks) = udp_masks {
        for mask in masks {
            let Some(obj) = mask.as_object() else {
                continue;
            };
            let Some(kind) = obj.get("type").and_then(Value::as_str) else {
                continue;
            };
            let settings = obj.get("settings").and_then(Value::as_object);
            match kind {
                "mkcp-legacy" => {
                    if let Some(s) = settings {
                        if out.header.is_none() {
                            out.header = extract_mkcp_legacy_header(s);
                        }
                        if out.seed.is_none() {
                            out.seed = s
                                .get("value")
                                .or_else(|| s.get("password"))
                                .or_else(|| s.get("seed"))
                                .and_then(Value::as_str)
                                .and_then(common::non_empty_str)
                                .map(str::to_owned);
                        }
                    }
                }
                "mkcp-aes128gcm" => {
                    if out.seed.is_none()
                        && let Some(s) = settings
                    {
                        out.seed = s
                            .get("password")
                            .and_then(Value::as_str)
                            .and_then(common::non_empty_str)
                            .map(str::to_owned);
                    }
                }
                "header" => {
                    if out.header.is_none()
                        && let Some(s) = settings
                        && let Some(h) = s.get("type").and_then(Value::as_str)
                    {
                        out.header = common::parse_mkcp_header(h);
                    }
                }
                other => {
                    if out.header.is_none() {
                        out.header = common::parse_mkcp_header(other);
                    }
                }
            }
        }
    }

    Ok(out)
}

fn extract_mkcp_legacy_header(settings: &Map<String, Value>) -> Option<MkcpHeader> {
    if let Some(header_val) = settings.get("header") {
        if let Some(s) = header_val.as_str() {
            return common::parse_mkcp_header(s);
        }
        if let Some(obj) = header_val.as_object()
            && let Some(s) = obj.get("type").and_then(Value::as_str)
        {
            return common::parse_mkcp_header(s);
        }
    }
    settings
        .get("headerType")
        .and_then(Value::as_str)
        .and_then(common::parse_mkcp_header)
}

fn parse_masque_stream(
    ms: &Map<String, Value>,
    out: &mut ParsedMasqueStream,
) -> Result<(), FieldError> {
    out.host =
        common::optional_non_empty_str(ms, "host", "masqueSettings.host")?.map(str::to_owned);
    out.uri = common::optional_non_empty_str(ms, "uri", "masqueSettings.uri")?
        .or(common::optional_non_empty_str(
            ms,
            "path",
            "masqueSettings.path",
        )?)
        .map(str::to_owned);
    out.mtu = helpers::optional_u32(ms, "mtu", "masqueSettings.mtu")?;
    out.network =
        common::optional_non_empty_str(ms, "network", "masqueSettings.network")?.map(str::to_owned);
    if let Some(warp) = helpers::optional_object(ms, "warp", "masqueSettings.warp")? {
        out.private_key =
            common::optional_non_empty_str(warp, "privateKey", "masqueSettings.warp.privateKey")?
                .map(str::to_owned);
        out.public_key =
            common::optional_non_empty_str(warp, "publicKey", "masqueSettings.warp.publicKey")?
                .map(str::to_owned);
        if let Some(addrs) =
            helpers::optional_string_array(warp, "address", "masqueSettings.warp.address")?
        {
            for addr in addrs {
                if addr.contains(':') {
                    if out.ipv6.is_none() {
                        out.ipv6 = Some(addr);
                    }
                } else if out.ipv4.is_none() {
                    out.ipv4 = Some(addr);
                }
            }
        }
    }
    Ok(())
}

fn parse_security(
    map: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<TlsOptions>, FieldError> {
    let security = common::optional_non_empty_str(map, "security", "streamSettings.security")?;
    match security {
        None | Some("none") => Ok(None),
        Some("tls") => {
            let tls_obj =
                helpers::optional_object(map, "tlsSettings", "streamSettings.tlsSettings")?;
            Ok(Some(parse_tls_settings(tls_obj, tag, warnings)?))
        }
        Some("reality") => {
            let reality_obj =
                helpers::optional_object(map, "realitySettings", "streamSettings.realitySettings")?
                    .ok_or_else(|| {
                        FieldError::field(
                            "streamSettings.realitySettings",
                            "missing realitySettings for security \"reality\"",
                        )
                    })?;
            let public_key = common::optional_non_empty_str(
                reality_obj,
                "publicKey",
                "realitySettings.publicKey",
            )?
            .ok_or_else(|| FieldError::field("realitySettings.publicKey", "missing publicKey"))?;
            Ok(Some(TlsOptions {
                enabled: true,
                server_name: common::optional_non_empty_str(
                    reality_obj,
                    "serverName",
                    "realitySettings.serverName",
                )?
                .map(str::to_owned),
                utls_fingerprint: common::optional_non_empty_str(
                    reality_obj,
                    "fingerprint",
                    "realitySettings.fingerprint",
                )?
                .map(str::to_owned),
                reality: Some(RealityOptions {
                    public_key: public_key.to_owned(),
                    short_id: common::optional_non_empty_str(
                        reality_obj,
                        "shortId",
                        "realitySettings.shortId",
                    )?
                    .map(str::to_owned),
                    spider_x: common::optional_non_empty_str(
                        reality_obj,
                        "spiderX",
                        "realitySettings.spiderX",
                    )?
                    .map(str::to_owned),
                }),
                ..TlsOptions::default()
            }))
        }
        Some(other) => Err(FieldError::field(
            "streamSettings.security",
            format!("unsupported Xray security \"{other}\""),
        )),
    }
}

fn parse_tls_settings(
    tls_obj: Option<&Map<String, Value>>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<TlsOptions, FieldError> {
    let Some(obj) = tls_obj else {
        return Ok(TlsOptions {
            enabled: true,
            ..TlsOptions::default()
        });
    };

    let mut pinned = Vec::new();
    for field in ["pinnedPeerCertSha256", "pinnedPeerCertificateChainSha256"] {
        if let Some(val) = obj.get(field).filter(|v| !v.is_null()) {
            collect_pinned_digests(val, field, tag, &mut pinned, warnings)?;
        }
    }

    let ech = common::optional_non_empty_str(obj, "echConfigList", "tlsSettings.echConfigList")?
        .and_then(crate::ir::ech_pem_to_base64)
        .map(|config_base64| EchOptions {
            config_base64: Some(config_base64),
            query_server_name: None,
        });

    let mut ca_certificate_pem = Vec::new();
    let mut client_identity = None;
    if let Some(certs_val) = obj.get("certificates").filter(|v| !v.is_null()) {
        let certs = certs_val
            .as_array()
            .ok_or_else(|| FieldError::field("tlsSettings.certificates", "expected array"))?;
        for (idx, item) in certs.iter().enumerate() {
            let cert_obj = item.as_object().ok_or_else(|| {
                FieldError::field(
                    &format!("tlsSettings.certificates.{idx}"),
                    "expected object",
                )
            })?;
            let cert_lines = helpers::optional_string_array(
                cert_obj,
                "certificate",
                &format!("tlsSettings.certificates.{idx}.certificate"),
            )?
            .unwrap_or_default();
            let key_lines = helpers::optional_string_array(
                cert_obj,
                "key",
                &format!("tlsSettings.certificates.{idx}.key"),
            )?
            .unwrap_or_default();
            let usage = helpers::optional_str(
                cert_obj,
                "usage",
                &format!("tlsSettings.certificates.{idx}.usage"),
            )?;
            if !cert_lines.is_empty() && !key_lines.is_empty() && client_identity.is_none() {
                client_identity = Some(ClientTlsIdentity {
                    certificate_pem: cert_lines,
                    private_key_pem: key_lines,
                });
            } else if !cert_lines.is_empty()
                && key_lines.is_empty()
                && matches!(usage, None | Some("verify"))
            {
                ca_certificate_pem.extend(cert_lines);
            }
        }
    }

    Ok(TlsOptions {
        enabled: true,
        server_name: common::optional_non_empty_str(obj, "serverName", "tlsSettings.serverName")?
            .map(str::to_owned),
        insecure: helpers::optional_bool(obj, "allowInsecure", "tlsSettings.allowInsecure")?
            .unwrap_or(false),
        alpn: helpers::optional_string_array(obj, "alpn", "tlsSettings.alpn")?.unwrap_or_default(),
        pinned_cert_sha256: pinned,
        client_identity,
        ca_certificate_pem,
        utls_fingerprint: common::optional_non_empty_str(
            obj,
            "fingerprint",
            "tlsSettings.fingerprint",
        )?
        .map(str::to_owned),
        reality: None,
        ech,
    })
}

fn collect_pinned_digests(
    value: &Value,
    field: &str,
    tag: &str,
    out: &mut Vec<[u8; 32]>,
    warnings: &mut Vec<String>,
) -> Result<(), FieldError> {
    let entries: Vec<&str> = match value {
        Value::String(s) => s
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .collect(),
        Value::Array(items) => {
            let mut list = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    FieldError::field(&format!("tlsSettings.{field}.{idx}"), "expected string")
                })?;
                if !s.trim().is_empty() {
                    list.push(s.trim());
                }
            }
            list
        }
        _ => {
            return Err(FieldError::field(
                &format!("tlsSettings.{field}"),
                "expected string or array of strings",
            ));
        }
    };

    for raw in entries {
        // 32-byte Base64 (43-44 chars) and 32-byte hex (64+ chars) never collide.
        if let Some(digest) =
            crate::ir::parse_sha256_base64(raw).or_else(|| crate::ir::parse_sha256_hex(raw))
        {
            if !out.contains(&digest) {
                out.push(digest);
            }
        } else {
            warnings.push(format!(
                "xray outbound \"{tag}\": ignoring invalid SHA-256 certificate pin in {field}"
            ));
        }
    }
    Ok(())
}

pub(super) fn parse_mux(map: &Map<String, Value>) -> Result<Option<MultiplexOptions>, FieldError> {
    let enabled = helpers::optional_bool(map, "enabled", "mux.enabled")?.unwrap_or(false);
    if !enabled {
        return Ok(None);
    }
    Ok(Some(MultiplexOptions {
        concurrency: helpers::optional_i32(map, "concurrency", "mux.concurrency")?,
        xudp_concurrency: helpers::optional_i32(map, "xudpConcurrency", "mux.xudpConcurrency")?,
        xudp_proxy_udp443: common::optional_non_empty_str(
            map,
            "xudpProxyUDP443",
            "mux.xudpProxyUDP443",
        )?
        .map(str::to_owned),
        ..MultiplexOptions::default()
    }))
}

pub(super) fn emit_mux(mux: &MultiplexOptions, tag: &str, warnings: &mut Vec<String>) -> Value {
    if mux.protocol.is_some()
        || mux.padding.is_some()
        || mux.brutal.is_some()
        || mux.max_connections.is_some()
        || mux.min_streams.is_some()
        || mux.max_streams.is_some()
    {
        warnings.push(format!(
            "xray outbound \"{tag}\": omitting unsupported sing-box multiplex fields"
        ));
    }
    let mut out = Map::new();
    out.insert("enabled".to_owned(), Value::Bool(true));
    common::insert_i32(&mut out, "concurrency", mux.concurrency);
    common::insert_i32(&mut out, "xudpConcurrency", mux.xudp_concurrency);
    common::insert_str(
        &mut out,
        "xudpProxyUDP443",
        mux.xudp_proxy_udp443.as_deref(),
    );
    Value::Object(out)
}

pub(super) fn emit_stream_settings(
    transport: Option<&Transport>,
    tls: Option<&TlsOptions>,
    dial: &DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<Map<String, Value>> {
    let mut stream = Map::new();
    let has_transport = match transport {
        Some(t) => {
            emit_transport(t, &mut stream, tag, warnings)?;
            true
        }
        None => false,
    };

    let has_tls = match tls.filter(|t| t.enabled || t.reality.is_some()) {
        Some(t) => {
            emit_security(t, &mut stream, tag, warnings)?;
            true
        }
        None => false,
    };

    let sockopt = emit_sockopt(dial);
    let has_sockopt = sockopt.is_some();
    if let Some(opt) = sockopt {
        stream.insert("sockopt".to_owned(), Value::Object(opt));
    }

    if !has_transport && !has_tls && !has_sockopt {
        return None;
    }
    if !has_transport {
        stream.insert("method".to_owned(), Value::String("raw".to_owned()));
    }
    Some(stream)
}

pub(super) fn emit_sockopt(dial: &DialOptions) -> Option<Map<String, Value>> {
    let mut opt = Map::new();
    common::insert_str(&mut opt, "dialerProxy", dial.detour.as_deref());
    common::insert_str(&mut opt, "interface", dial.bind_interface.as_deref());
    common::insert_u32(&mut opt, "mark", dial.routing_mark);
    common::insert_bool(&mut opt, "tcpFastOpen", dial.tcp_fast_open);
    common::insert_bool(&mut opt, "tcpMptcp", dial.tcp_multi_path);
    if let Some(strategy) = dial.ip_version {
        opt.insert(
            "domainStrategy".to_owned(),
            Value::String(common::emit_ip_strategy(strategy).to_owned()),
        );
    }
    (!opt.is_empty()).then_some(opt)
}

fn emit_transport(
    transport: &Transport,
    stream: &mut Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<()> {
    match transport {
        Transport::RawHttp(http) => emit_raw_http(http, stream),
        Transport::H2(_) => {
            warnings.push(format!(
                "skipping outbound \"{tag}\": HTTP/2 transport is unsupported in Xray v26"
            ));
            return None;
        }
        Transport::Ws(ws) => emit_ws(ws, stream, tag, warnings)?,
        Transport::HttpUpgrade(hu) => emit_httpupgrade(hu, stream, tag, warnings),
        Transport::Grpc(grpc) => {
            stream.insert("method".to_owned(), Value::String("grpc".to_owned()));
            let mut obj = Map::new();
            common::insert_str(&mut obj, "serviceName", grpc.service_name.as_deref());
            common::insert_str(&mut obj, "authority", grpc.authority.as_deref());
            common::insert_bool(&mut obj, "multiMode", grpc.multi_mode);
            if !obj.is_empty() {
                stream.insert("grpcSettings".to_owned(), Value::Object(obj));
            }
        }
        Transport::Xhttp(xhttp) => {
            if xhttp.mode == Some(XhttpMode::StreamOne) && xhttp.download_settings.is_some() {
                warnings.push(format!(
                    "skipping outbound \"{tag}\": XHTTP mode \"stream-one\" cannot be combined with downloadSettings"
                ));
                return None;
            }
            stream.insert("method".to_owned(), Value::String("xhttp".to_owned()));
            let obj = emit_xhttp(xhttp, tag, warnings)?;
            stream.insert("xhttpSettings".to_owned(), Value::Object(obj));
        }
        Transport::Mkcp(kcp) => emit_mkcp(kcp, stream),
    }
    Some(())
}

fn emit_raw_http(http: &Http1Transport, stream: &mut Map<String, Value>) {
    stream.insert("method".to_owned(), Value::String("raw".to_owned()));
    let mut request = Map::new();
    common::insert_str(&mut request, "method", http.method.as_deref());
    common::insert_string_vec(&mut request, "path", &http.paths);
    if !http.headers.is_empty() {
        let mut headers = Map::new();
        for (k, values) in &http.headers {
            headers.insert(
                k.clone(),
                Value::Array(values.iter().cloned().map(Value::String).collect()),
            );
        }
        request.insert("headers".to_owned(), Value::Object(headers));
    }
    let mut header = Map::new();
    header.insert("type".to_owned(), Value::String("http".to_owned()));
    if !request.is_empty() {
        header.insert("request".to_owned(), Value::Object(request));
    }
    let mut raw = Map::new();
    raw.insert("header".to_owned(), Value::Object(header));
    stream.insert("rawSettings".to_owned(), Value::Object(raw));
}

fn emit_ws(
    ws: &WsTransport,
    stream: &mut Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<()> {
    if let Some(header_name) = ws.early_data_header_name.as_deref()
        && !header_name.eq_ignore_ascii_case("Sec-WebSocket-Protocol")
    {
        warnings.push(format!(
            "skipping outbound \"{tag}\": custom WebSocket early data header \"{header_name}\" is unsupported in Xray"
        ));
        return None;
    }
    stream.insert("method".to_owned(), Value::String("ws".to_owned()));
    let mut obj = Map::new();
    let path = append_ws_early_data(ws.path.as_deref(), ws.max_early_data);
    common::insert_str(&mut obj, "path", path.as_deref());
    let (host, headers) = common::take_host_header(&ws.headers);
    common::insert_str(&mut obj, "host", host.as_deref());
    if !headers.is_empty() {
        obj.insert("headers".to_owned(), common::emit_header_map(&headers));
    }
    if !obj.is_empty() {
        stream.insert("wsSettings".to_owned(), Value::Object(obj));
    }
    Some(())
}

fn emit_httpupgrade(
    hu: &HttpUpgradeTransport,
    stream: &mut Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) {
    if hu.fast_open.is_some() {
        warnings.push(format!(
            "xray outbound \"{tag}\": omitting unsupported httpupgrade fast_open flag"
        ));
    }
    stream.insert("method".to_owned(), Value::String("httpupgrade".to_owned()));
    let mut obj = Map::new();
    common::insert_str(&mut obj, "path", hu.path.as_deref());
    let (host, headers) = common::take_host_header(&hu.headers);
    common::insert_str(&mut obj, "host", host.as_deref());
    if !headers.is_empty() {
        obj.insert("headers".to_owned(), common::emit_header_map(&headers));
    }
    if !obj.is_empty() {
        stream.insert("httpupgradeSettings".to_owned(), Value::Object(obj));
    }
}

fn emit_mkcp(kcp: &MkcpTransport, stream: &mut Map<String, Value>) {
    stream.insert("method".to_owned(), Value::String("mkcp".to_owned()));
    let mut obj = Map::new();
    common::insert_u32(&mut obj, "mtu", kcp.mtu);
    common::insert_u32(&mut obj, "tti", kcp.tti);
    common::insert_u32(&mut obj, "uplinkCapacity", kcp.uplink_capacity);
    common::insert_u32(&mut obj, "downlinkCapacity", kcp.downlink_capacity);
    common::insert_bool(&mut obj, "congestion", kcp.congestion);
    common::insert_u32(&mut obj, "readBufferSize", kcp.read_buffer);
    common::insert_u32(&mut obj, "writeBufferSize", kcp.write_buffer);
    stream.insert("kcpSettings".to_owned(), Value::Object(obj));

    if kcp.header.is_some() || kcp.seed.is_some() {
        let mut mask_settings = Map::new();
        if let Some(header) = kcp.header {
            mask_settings.insert(
                "header".to_owned(),
                Value::String(header.as_hiddify_str().to_owned()),
            );
        }
        common::insert_str(&mut mask_settings, "value", kcp.seed.as_deref());
        let mut entry = Map::new();
        entry.insert("type".to_owned(), Value::String("mkcp-legacy".to_owned()));
        entry.insert("settings".to_owned(), Value::Object(mask_settings));
        let mut fm = Map::new();
        fm.insert("udp".to_owned(), Value::Array(vec![Value::Object(entry)]));
        stream.insert("finalmask".to_owned(), Value::Object(fm));
    }
}

fn append_ws_early_data(path: Option<&str>, max_early_data: Option<u32>) -> Option<String> {
    let Some(ed) = max_early_data else {
        return path.map(str::to_owned);
    };
    let raw = path.unwrap_or("/");
    let (without_fragment, fragment) = match raw.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (raw, None),
    };
    if let Some((_, query)) = without_fragment.split_once('?')
        && query
            .split('&')
            .any(|pair| pair == "ed" || pair.starts_with("ed="))
    {
        return Some(raw.to_owned());
    }
    let sep = if without_fragment.contains('?') {
        '&'
    } else {
        '?'
    };
    Some(fragment.map_or_else(
        || format!("{without_fragment}{sep}ed={ed}"),
        |frag| format!("{without_fragment}{sep}ed={ed}#{frag}"),
    ))
}

fn emit_xhttp(
    xhttp: &XhttpTransport,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<Map<String, Value>> {
    let mut obj = Map::new();
    common::insert_str(&mut obj, "mode", xhttp.mode.map(XhttpMode::as_str));
    common::insert_str(&mut obj, "host", xhttp.host.as_deref());
    common::insert_str(&mut obj, "path", xhttp.path.as_deref());

    let mut extra = Map::new();
    if !xhttp.headers.is_empty() {
        extra.insert(
            "headers".to_owned(),
            common::emit_header_map(&xhttp.headers),
        );
    }
    common::insert_bool(&mut extra, "noGRPCHeader", xhttp.no_grpc_header);
    if let Some(v) = &xhttp.x_padding_bytes {
        extra.insert("xPaddingBytes".to_owned(), common::emit_range_or_int(v));
    }
    common::insert_bool(&mut extra, "xPaddingObfsMode", xhttp.x_padding_obfs_mode);
    common::insert_str(&mut extra, "xPaddingKey", xhttp.x_padding_key.as_deref());
    common::insert_str(
        &mut extra,
        "xPaddingHeader",
        xhttp.x_padding_header.as_deref(),
    );
    common::insert_str(
        &mut extra,
        "xPaddingPlacement",
        xhttp.x_padding_placement.as_deref(),
    );
    common::insert_str(
        &mut extra,
        "xPaddingMethod",
        xhttp.x_padding_method.as_deref(),
    );
    common::insert_str(
        &mut extra,
        "uplinkHTTPMethod",
        xhttp.uplink_http_method.as_deref(),
    );
    common::insert_str(
        &mut extra,
        "sessionPlacement",
        xhttp.session_placement.as_deref(),
    );
    common::insert_str(&mut extra, "sessionKey", xhttp.session_key.as_deref());
    common::insert_str(&mut extra, "seqPlacement", xhttp.seq_placement.as_deref());
    common::insert_str(&mut extra, "seqKey", xhttp.seq_key.as_deref());
    common::insert_str(
        &mut extra,
        "uplinkDataPlacement",
        xhttp.uplink_data_placement.as_deref(),
    );
    common::insert_str(
        &mut extra,
        "uplinkDataKey",
        xhttp.uplink_data_key.as_deref(),
    );
    common::insert_u64(&mut extra, "uplinkChunkSize", xhttp.uplink_chunk_size);
    if let Some(v) = &xhttp.sc_max_each_post_bytes {
        extra.insert(
            "scMaxEachPostBytes".to_owned(),
            common::emit_range_or_int(v),
        );
    }
    if let Some(v) = &xhttp.sc_min_posts_interval_ms {
        extra.insert(
            "scMinPostsIntervalMs".to_owned(),
            common::emit_range_or_int(v),
        );
    }
    if let Some(reuse) = &xhttp.reuse_settings {
        let xmux = emit_xmux(reuse);
        if !xmux.is_empty() {
            extra.insert("xmux".to_owned(), Value::Object(xmux));
        }
    }
    if let Some(dl) = &xhttp.download_settings {
        let dl_obj = emit_download_settings(dl, tag, warnings)?;
        extra.insert("downloadSettings".to_owned(), Value::Object(dl_obj));
    }
    if !extra.is_empty() {
        obj.insert("extra".to_owned(), Value::Object(extra));
    }
    Some(obj)
}

fn emit_xmux(reuse: &XhttpReuseSettings) -> Map<String, Value> {
    let mut xmux = Map::new();
    if let Some(v) = &reuse.max_concurrency {
        xmux.insert("maxConcurrency".to_owned(), common::emit_range_or_int(v));
    }
    if let Some(v) = &reuse.max_connections {
        xmux.insert("maxConnections".to_owned(), common::emit_range_or_int(v));
    }
    if let Some(v) = &reuse.c_max_reuse_times {
        xmux.insert("cMaxReuseTimes".to_owned(), common::emit_range_or_int(v));
    }
    if let Some(v) = &reuse.h_max_request_times {
        xmux.insert("hMaxRequestTimes".to_owned(), common::emit_range_or_int(v));
    }
    if let Some(v) = &reuse.h_max_reusable_secs {
        xmux.insert("hMaxReusableSecs".to_owned(), common::emit_range_or_int(v));
    }
    common::insert_i64(&mut xmux, "hKeepAlivePeriod", reuse.h_keep_alive_period);
    xmux
}

fn emit_download_settings(
    dl: &XhttpDownloadSettings,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<Map<String, Value>> {
    let mut out = Map::new();
    common::insert_str(&mut out, "address", dl.server.as_deref());
    common::insert_u16(&mut out, "port", dl.port);
    out.insert("method".to_owned(), Value::String("xhttp".to_owned()));

    if let Some(tls) = dl.tls.as_ref().filter(|t| t.enabled || t.reality.is_some()) {
        emit_security(tls, &mut out, tag, warnings)?;
    }

    let mut nested = Map::new();
    common::insert_str(&mut nested, "host", dl.host.as_deref());
    common::insert_str(&mut nested, "path", dl.path.as_deref());
    let mut extra = Map::new();
    if !dl.headers.is_empty() {
        extra.insert("headers".to_owned(), common::emit_header_map(&dl.headers));
    }
    if let Some(reuse) = &dl.reuse_settings {
        let xmux = emit_xmux(reuse);
        if !xmux.is_empty() {
            extra.insert("xmux".to_owned(), Value::Object(xmux));
        }
    }
    if !extra.is_empty() {
        nested.insert("extra".to_owned(), Value::Object(extra));
    }
    if !nested.is_empty() {
        out.insert("xhttpSettings".to_owned(), Value::Object(nested));
    }
    Some(out)
}

pub(super) fn emit_security(
    tls: &TlsOptions,
    stream: &mut Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<()> {
    if let Some(reality) = &tls.reality {
        if tls.ech.is_some()
            || tls.client_identity.is_some()
            || !tls.ca_certificate_pem.is_empty()
            || !tls.pinned_cert_sha256.is_empty()
        {
            warnings.push(format!(
                "skipping outbound \"{tag}\": Xray REALITY cannot be combined with ECH, custom CA, mTLS identity, or certificate pins"
            ));
            return None;
        }
        stream.insert("security".to_owned(), Value::String("reality".to_owned()));
        let mut obj = Map::new();
        common::insert_str(&mut obj, "serverName", tls.server_name.as_deref());
        common::insert_str(&mut obj, "fingerprint", tls.utls_fingerprint.as_deref());
        obj.insert(
            "publicKey".to_owned(),
            Value::String(reality.public_key.clone()),
        );
        common::insert_str(&mut obj, "shortId", reality.short_id.as_deref());
        common::insert_str(&mut obj, "spiderX", reality.spider_x.as_deref());
        stream.insert("realitySettings".to_owned(), Value::Object(obj));
        return Some(());
    }

    if let Some(ech) = &tls.ech
        && ech.config_base64.is_none()
        && ech.query_server_name.is_some()
    {
        warnings.push(format!(
            "skipping outbound \"{tag}\": ECH query_server_name without echConfigList is unsupported in Xray"
        ));
        return None;
    }

    stream.insert("security".to_owned(), Value::String("tls".to_owned()));
    let mut obj = Map::new();
    common::insert_str(&mut obj, "serverName", tls.server_name.as_deref());
    if tls.insecure {
        obj.insert("allowInsecure".to_owned(), Value::Bool(true));
    }
    common::insert_string_vec(&mut obj, "alpn", &tls.alpn);
    common::insert_str(&mut obj, "fingerprint", tls.utls_fingerprint.as_deref());
    if !tls.pinned_cert_sha256.is_empty() {
        // Xray v26 accepts comma-separated lowercase hex SHA-256 digests in pinnedPeerCertSha256.
        let joined = tls
            .pinned_cert_sha256
            .iter()
            .map(crate::ir::format_sha256_hex)
            .collect::<Vec<_>>()
            .join(",");
        obj.insert("pinnedPeerCertSha256".to_owned(), Value::String(joined));
    }
    if let Some(ech_b64) = tls
        .ech
        .as_ref()
        .and_then(|e| e.config_base64.as_deref())
        .and_then(common::non_empty_str)
    {
        obj.insert(
            "echConfigList".to_owned(),
            Value::String(ech_b64.to_owned()),
        );
    }
    let mut certs = Vec::new();
    if !tls.ca_certificate_pem.is_empty() {
        let mut entry = Map::new();
        entry.insert("usage".to_owned(), Value::String("verify".to_owned()));
        common::insert_string_vec(&mut entry, "certificate", &tls.ca_certificate_pem);
        certs.push(Value::Object(entry));
    }
    if let Some(identity) = &tls.client_identity {
        let mut entry = Map::new();
        common::insert_string_vec(&mut entry, "certificate", &identity.certificate_pem);
        common::insert_string_vec(&mut entry, "key", &identity.private_key_pem);
        certs.push(Value::Object(entry));
    }
    if !certs.is_empty() {
        obj.insert("certificates".to_owned(), Value::Array(certs));
    }
    if !obj.is_empty() {
        stream.insert("tlsSettings".to_owned(), Value::Object(obj));
    }
    Some(())
}
