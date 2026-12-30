//! Clash parsers for V2Ray transports, `vmess` (incl. `mkcp-opts`), and `vless` (incl. `xhttp-opts`).

use std::str::FromStr as _;

use serde_json::{Map, Value};

use super::super::common;
use crate::ir::{
    GrpcTransport, H2Transport, Http1Transport, HttpUpgradeTransport, IrNode, IrProtocol,
    MkcpTransport, RangeOrInt, TlsOptions, Transport, VlessProxy, VmessProxy, WsTransport,
    XhttpDownloadSettings, XhttpMode, XhttpReuseSettings, XhttpTransport,
};
use crate::wire::helpers::{self, FieldError};

const VMESS_NETWORKS: &[&str] = &["ws", "h2", "http", "grpc", "tcp", "kcp"];
const VMESS_CIPHERS: &[&str] = &["aes-128-gcm", "chacha20-poly1305", "auto", "none", "zero"];
const VLESS_NETWORKS: &[&str] = &["ws", "h2", "http", "grpc", "tcp", "xhttp"];
const VLESS_SECURITIES: &[&str] = &["tls", "reality", "none"];
const PACKET_ENCODINGS: &[&str] = &["packetaddr", "xudp"];

pub(super) fn parse_base_transport(
    proxy: &Map<String, Value>,
) -> Result<Option<Transport>, FieldError> {
    if let Some(http_opts) = helpers::optional_object(proxy, "http-opts", "http-opts")? {
        let method =
            helpers::optional_str(http_opts, "method", "http-opts.method")?.map(str::to_owned);
        let paths = helpers::optional_string_array(http_opts, "path", "http-opts.path")?
            .unwrap_or_default();
        let headers = helpers::optional_string_vec_map(http_opts, "headers", "http-opts.headers")?
            .unwrap_or_default();
        return Ok(Some(Transport::RawHttp(Http1Transport {
            method,
            paths,
            headers,
        })));
    }

    if let Some(h2_opts) = helpers::optional_object(proxy, "h2-opts", "h2-opts")? {
        let hosts =
            helpers::optional_string_array(h2_opts, "host", "h2-opts.host")?.unwrap_or_default();
        let path = helpers::optional_str(h2_opts, "path", "h2-opts.path")?.map(str::to_owned);
        return Ok(Some(Transport::H2(H2Transport { hosts, path })));
    }

    if let Some(ws_opts) = helpers::optional_object(proxy, "ws-opts", "ws-opts")? {
        let is_upgrade =
            helpers::optional_bool(ws_opts, "v2ray-http-upgrade", "ws-opts.v2ray-http-upgrade")?
                == Some(true);
        let path = helpers::optional_str(ws_opts, "path", "ws-opts.path")?.map(str::to_owned);
        let headers = helpers::optional_string_btree_map(ws_opts, "headers", "ws-opts.headers")?
            .unwrap_or_default();
        if is_upgrade {
            let fast_open = helpers::optional_bool(
                ws_opts,
                "v2ray-http-upgrade-fast-open",
                "ws-opts.v2ray-http-upgrade-fast-open",
            )?;
            return Ok(Some(Transport::HttpUpgrade(HttpUpgradeTransport {
                path,
                headers,
                fast_open,
            })));
        }
        let max_early_data =
            helpers::optional_u32(ws_opts, "max-early-data", "ws-opts.max-early-data")?;
        let early_data_header_name = helpers::optional_str(
            ws_opts,
            "early-data-header-name",
            "ws-opts.early-data-header-name",
        )?
        .map(str::to_owned);
        return Ok(Some(Transport::Ws(WsTransport {
            path,
            headers,
            max_early_data,
            early_data_header_name,
        })));
    }

    if let Some(grpc_opts) = helpers::optional_object(proxy, "grpc-opts", "grpc-opts")? {
        let service_name = helpers::optional_str(
            grpc_opts,
            "grpc-service-name",
            "grpc-opts.grpc-service-name",
        )?
        .map(str::to_owned);
        return Ok(Some(Transport::Grpc(GrpcTransport {
            service_name,
            authority: None,
            multi_mode: None,
        })));
    }

    Ok(None)
}

fn parse_mkcp(opts: Option<&Map<String, Value>>) -> Result<Transport, FieldError> {
    let Some(mkcp) = opts else {
        return Ok(Transport::Mkcp(MkcpTransport::default()));
    };
    let header = match helpers::optional_str(mkcp, "header", "mkcp-opts.header")? {
        Some(raw) => common::parse_mkcp_header(raw)?,
        None => None,
    };
    Ok(Transport::Mkcp(MkcpTransport {
        mtu: common::optional_positive_u32(mkcp, "mtu", "mkcp-opts.mtu")?,
        tti: common::optional_positive_u32(mkcp, "tti", "mkcp-opts.tti")?,
        uplink_capacity: common::optional_positive_u32(
            mkcp,
            "uplink-capacity",
            "mkcp-opts.uplink-capacity",
        )?,
        downlink_capacity: common::optional_positive_u32(
            mkcp,
            "downlink-capacity",
            "mkcp-opts.downlink-capacity",
        )?,
        congestion: helpers::optional_bool(mkcp, "congestion", "mkcp-opts.congestion")?,
        read_buffer: common::optional_positive_u32(mkcp, "read-buffer", "mkcp-opts.read-buffer")?,
        write_buffer: common::optional_positive_u32(
            mkcp,
            "write-buffer",
            "mkcp-opts.write-buffer",
        )?,
        seed: helpers::optional_str(mkcp, "seed", "mkcp-opts.seed")?.map(str::to_owned),
        header,
    }))
}

fn parse_positive_u64_field(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<u64>, FieldError> {
    let Some(range) = common::optional_range_or_int(map, key, path)? else {
        return Ok(None);
    };
    let parsed = match range {
        RangeOrInt::Int(num) => Some(num),
        RangeOrInt::Range(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                trimmed.parse::<u64>().ok()
            } else {
                None
            }
        }
    };
    match parsed {
        Some(num) if num > 0 => Ok(Some(num)),
        _ => Err(FieldError::field(path, "must be a positive integer")),
    }
}

fn parse_reuse_settings(
    reuse: &Map<String, Value>,
    path: &str,
) -> Result<XhttpReuseSettings, FieldError> {
    let max_concurrency = common::optional_range_or_int(
        reuse,
        "max-concurrency",
        &format!("{path}.max-concurrency"),
    )?;
    let max_connections = common::optional_range_or_int(
        reuse,
        "max-connections",
        &format!("{path}.max-connections"),
    )?;
    if max_connections
        .as_ref()
        .is_some_and(RangeOrInt::is_positive_upper_bound)
        && max_concurrency
            .as_ref()
            .is_some_and(RangeOrInt::is_positive_upper_bound)
    {
        return Err(FieldError::field(
            path,
            "cannot specify both max-connections and max-concurrency",
        ));
    }

    Ok(XhttpReuseSettings {
        max_concurrency,
        max_connections,
        c_max_reuse_times: common::optional_range_or_int(
            reuse,
            "c-max-reuse-times",
            &format!("{path}.c-max-reuse-times"),
        )?,
        h_max_request_times: common::optional_range_or_int(
            reuse,
            "h-max-request-times",
            &format!("{path}.h-max-request-times"),
        )?,
        h_max_reusable_secs: common::optional_range_or_int(
            reuse,
            "h-max-reusable-secs",
            &format!("{path}.h-max-reusable-secs"),
        )?,
        h_keep_alive_period: helpers::optional_i64(
            reuse,
            "h-keep-alive-period",
            &format!("{path}.h-keep-alive-period"),
        )?,
    })
}

fn override_if_present(
    target: &mut Map<String, Value>,
    source: &Map<String, Value>,
    src_key: &str,
    dst_key: &str,
) {
    if let Some(value) = source.get(src_key).filter(|v| !v.is_null()) {
        target.insert(dst_key.to_owned(), value.clone());
    }
}

const TLS_KEYS: &[&str] = &[
    "sni",
    "servername",
    "skip-cert-verify",
    "alpn",
    "fingerprint",
    "client-fingerprint",
    "reality-opts",
    "ech-opts",
    "certificate",
    "private-key",
];

fn parse_download_tls(
    proxy: &Map<String, Value>,
    outer_uses_tls: bool,
    download: &Map<String, Value>,
    dl_tls_flag: Option<bool>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<TlsOptions>, FieldError> {
    let enabled = if dl_tls_flag == Some(false) {
        false
    } else {
        dl_tls_flag == Some(true)
            || download.get("reality-opts").is_some_and(|v| !v.is_null())
            || download.get("ech-opts").is_some_and(|v| !v.is_null())
            || outer_uses_tls
    };
    if !enabled {
        return Ok(None);
    }

    let mut merged = Map::with_capacity(TLS_KEYS.len());
    for &key in TLS_KEYS {
        override_if_present(&mut merged, proxy, key, key);
    }
    // Download `servername` overrides both `sni` and `servername` to match mihomo/legacy behavior.
    override_if_present(&mut merged, download, "servername", "sni");
    for &key in TLS_KEYS {
        override_if_present(&mut merged, download, key, key);
    }
    common::parse_tls_fields(&merged, true, tag, warnings).map(Some)
}

fn parse_download_settings(
    proxy: &Map<String, Value>,
    outer_uses_tls: bool,
    opts: &Map<String, Value>,
    mode: Option<XhttpMode>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<XhttpDownloadSettings>, FieldError> {
    let dl_path = "xhttp-opts.download-settings";
    let Some(download) = helpers::optional_object(opts, "download-settings", dl_path)? else {
        return Ok(None);
    };
    if mode == Some(XhttpMode::StreamOne) {
        return Err(FieldError::new(
            "xhttp mode \"stream-one\" cannot be used with download-settings",
        ));
    }

    let server =
        helpers::optional_str(download, "server", &format!("{dl_path}.server"))?.map(str::to_owned);
    let port = helpers::optional_u16_port(download, "port", &format!("{dl_path}.port"))?;
    let opt_host = helpers::optional_str(download, "host", &format!("{dl_path}.host"))?;
    let path =
        helpers::optional_str(download, "path", &format!("{dl_path}.path"))?.map(str::to_owned);
    let raw_headers =
        helpers::optional_string_btree_map(download, "headers", &format!("{dl_path}.headers"))?
            .unwrap_or_default();
    let (host_header, headers) = common::strip_host_header(&raw_headers);
    let host = opt_host
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(host_header);
    let reuse_settings = helpers::optional_object(
        download,
        "reuse-settings",
        &format!("{dl_path}.reuse-settings"),
    )?
    .map(|reuse| parse_reuse_settings(reuse, &format!("{dl_path}.reuse-settings")))
    .transpose()?;
    let dl_tls_flag = helpers::optional_bool(download, "tls", &format!("{dl_path}.tls"))?;
    let tls = parse_download_tls(proxy, outer_uses_tls, download, dl_tls_flag, tag, warnings)?;

    Ok(Some(XhttpDownloadSettings {
        server,
        port,
        host,
        path,
        headers,
        reuse_settings,
        tls,
    }))
}

fn parse_xhttp(
    proxy: &Map<String, Value>,
    outer_uses_tls: bool,
    opts: Option<&Map<String, Value>>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Transport, FieldError> {
    let Some(opts) = opts else {
        return Ok(Transport::Xhttp(Box::default()));
    };

    let mode = match helpers::optional_str(opts, "mode", "xhttp-opts.mode")? {
        None => None,
        Some(raw) => Some(
            XhttpMode::from_str(raw).map_err(|msg| FieldError::field("xhttp-opts.mode", msg))?,
        ),
    };
    let opt_host = helpers::optional_str(opts, "host", "xhttp-opts.host")?;
    let raw_headers = helpers::optional_string_btree_map(opts, "headers", "xhttp-opts.headers")?
        .unwrap_or_default();
    let (host_header, headers) = common::strip_host_header(&raw_headers);
    let host = opt_host
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(host_header);
    let reuse_settings =
        helpers::optional_object(opts, "reuse-settings", "xhttp-opts.reuse-settings")?
            .map(|reuse| parse_reuse_settings(reuse, "xhttp-opts.reuse-settings"))
            .transpose()?;
    let download_settings =
        parse_download_settings(proxy, outer_uses_tls, opts, mode, tag, warnings)?;

    let opt_str = |key: &str| -> Result<Option<String>, FieldError> {
        Ok(helpers::optional_str(opts, key, &format!("xhttp-opts.{key}"))?.map(str::to_owned))
    };
    let opt_range = |key: &str| -> Result<Option<RangeOrInt>, FieldError> {
        common::optional_range_or_int(opts, key, &format!("xhttp-opts.{key}"))
    };

    Ok(Transport::Xhttp(Box::new(XhttpTransport {
        mode,
        path: opt_str("path")?,
        host,
        headers,
        no_grpc_header: helpers::optional_bool(
            opts,
            "no-grpc-header",
            "xhttp-opts.no-grpc-header",
        )?,
        x_padding_bytes: opt_range("x-padding-bytes")?,
        x_padding_obfs_mode: helpers::optional_bool(
            opts,
            "x-padding-obfs-mode",
            "xhttp-opts.x-padding-obfs-mode",
        )?,
        x_padding_key: opt_str("x-padding-key")?,
        x_padding_header: opt_str("x-padding-header")?,
        x_padding_placement: opt_str("x-padding-placement")?,
        x_padding_method: opt_str("x-padding-method")?,
        uplink_http_method: opt_str("uplink-http-method")?,
        session_placement: opt_str("session-placement")?,
        session_key: opt_str("session-key")?,
        seq_placement: opt_str("seq-placement")?,
        seq_key: opt_str("seq-key")?,
        uplink_data_placement: opt_str("uplink-data-placement")?,
        uplink_data_key: opt_str("uplink-data-key")?,
        uplink_chunk_size: parse_positive_u64_field(
            opts,
            "uplink-chunk-size",
            "xhttp-opts.uplink-chunk-size",
        )?,
        sc_max_each_post_bytes: opt_range("sc-max-each-post-bytes")?,
        sc_min_posts_interval_ms: opt_range("sc-min-posts-interval-ms")?,
        reuse_settings,
        download_settings,
    })))
}

pub(super) fn parse_vmess(
    proxy: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let server = helpers::required_str(proxy, "server", "server")?;
    let port = helpers::required_u16_port(proxy, "port", "port")?;
    let dial = common::parse_dial(proxy)?;
    let uuid = helpers::required_str(proxy, "uuid", "uuid")?;
    let alter_id = common::coerce_required_u32(proxy, "alterId", "alterId")?;
    let cipher = common::required_enum_str(proxy, "cipher", "cipher", VMESS_CIPHERS)?;
    let global_padding = helpers::optional_bool(proxy, "global-padding", "global-padding")?;
    let authenticated_length =
        helpers::optional_bool(proxy, "authenticated-length", "authenticated-length")?;
    let packet_encoding = common::optional_enum_str(
        proxy,
        "packet-encoding",
        "packet-encoding",
        PACKET_ENCODINGS,
    )?
    .map(str::to_owned);
    let network = common::optional_enum_str(proxy, "network", "network", VMESS_NETWORKS)?;
    let mkcp_opts = helpers::optional_object(proxy, "mkcp-opts", "mkcp-opts")?;

    let transport = if network == Some("kcp") || mkcp_opts.is_some() {
        Some(parse_mkcp(mkcp_opts)?)
    } else {
        parse_base_transport(proxy)?
    };
    let multiplex = common::parse_multiplex(proxy.get("smux"))?;
    let tls_enabled = helpers::optional_bool(proxy, "tls", "tls")? == Some(true);
    let parsed_tls = common::parse_tls_fields(proxy, tls_enabled, tag, warnings)?;
    let tls = tls_enabled.then_some(parsed_tls);

    Ok(IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::Vmess(Box::new(VmessProxy {
            server: server.to_owned(),
            port,
            uuid: uuid.to_owned(),
            alter_id,
            cipher: cipher.to_owned(),
            global_padding,
            authenticated_length,
            packet_encoding,
            transport,
            tls,
            multiplex,
        })),
        dial,
        auxiliary: false,
    })
}

fn vless_uses_tls(proxy: &Map<String, Value>, security: Option<&str>) -> bool {
    proxy.get("tls").and_then(Value::as_bool) == Some(true)
        || matches!(security, Some("tls" | "reality"))
        || proxy.get("reality-opts").is_some_and(|v| !v.is_null())
        || proxy.get("ech-opts").is_some_and(|v| !v.is_null())
}

pub(super) fn parse_vless(
    proxy: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let server = helpers::required_str(proxy, "server", "server")?;
    let port = helpers::required_u16_port(proxy, "port", "port")?;
    let dial = common::parse_dial(proxy)?;
    let uuid = helpers::required_str(proxy, "uuid", "uuid")?;
    let flow = helpers::optional_str(proxy, "flow", "flow")?.map(str::to_owned);
    let security = common::optional_enum_str(proxy, "security", "security", VLESS_SECURITIES)?;
    let encryption = helpers::optional_str(proxy, "encryption", "encryption")?
        .filter(|val| !val.is_empty() && *val != "none")
        .map(str::to_owned);
    let packet_encoding = common::optional_enum_str(
        proxy,
        "packet-encoding",
        "packet-encoding",
        PACKET_ENCODINGS,
    )?
    .map(str::to_owned);
    let client_version =
        helpers::optional_str(proxy, "client-version", "client-version")?.map(str::to_owned);
    let network = common::optional_enum_str(proxy, "network", "network", VLESS_NETWORKS)?;
    let xhttp_opts = helpers::optional_object(proxy, "xhttp-opts", "xhttp-opts")?;

    let uses_tls = vless_uses_tls(proxy, security);
    let transport = if network == Some("xhttp") || xhttp_opts.is_some() {
        Some(parse_xhttp(proxy, uses_tls, xhttp_opts, tag, warnings)?)
    } else {
        parse_base_transport(proxy)?
    };
    let multiplex = common::parse_multiplex(proxy.get("smux"))?;
    let parsed_tls = common::parse_tls_fields(proxy, uses_tls, tag, warnings)?;
    let tls = uses_tls.then_some(parsed_tls);

    Ok(IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::Vless(Box::new(VlessProxy {
            server: server.to_owned(),
            port,
            uuid: uuid.to_owned(),
            flow,
            encryption,
            packet_encoding,
            client_version,
            transport,
            tls,
            multiplex,
        })),
        dial,
        auxiliary: false,
    })
}
