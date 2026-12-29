//! VLESS protocol converter with optional Hiddify encryption and XHTTP transport support.

use serde_json::{Map, Number, Value};

use super::helpers::{
    insert_bool, insert_str, optional_enum_str, optional_int, optional_string_or_number,
    required_number, validate_dial_fields, validate_ech_opts, validate_reality_opts,
    validate_tls_fields, validate_transport_option_blocks,
};
use crate::common::dial::{insert_dial_fields, insert_network_field};
use crate::common::multiplex::convert_multiplex;
use crate::common::tls::convert_tls;
use crate::common::transport::{convert_transport, strip_host_header};
use crate::common::{
    insert_if_some, optional_bool, optional_number, optional_object, optional_str,
    optional_string_array, optional_string_map, required_str,
};
use crate::envelope::{ConvertedProxy, as_outbound};
use crate::options::SingboxVariant;
use crate::protocols::ProtocolError;
use crate::protocols::std_protocols::VLESS_FLOW;
use crate::schema_shape::{
    CLASH_ECH_OPTS_SHAPE, CLASH_PROXY_BASE_VMESS_OR_VLESS_SHAPE, CLASH_RANGE_SHAPE,
    CLASH_REALITY_OPTS_SHAPE, FieldShape,
};

const VLESS_NETWORKS: &[&str] = &["ws", "h2", "http", "grpc", "tcp", "xhttp"];
const VLESS_SECURITIES: &[&str] = &["tls", "reality", "none"];
const XHTTP_MODES: &[&str] = &["auto", "packet-up", "stream-up", "stream-one"];
const PACKET_ENCODINGS: &[&str] = &["packetaddr", "xudp"];

const XHTTP_REUSE_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("max-concurrency", CLASH_RANGE_SHAPE),
        ("max-connections", CLASH_RANGE_SHAPE),
        ("c-max-reuse-times", CLASH_RANGE_SHAPE),
        ("h-max-request-times", CLASH_RANGE_SHAPE),
        ("h-max-reusable-secs", CLASH_RANGE_SHAPE),
    ],
    extends: &[],
};

const XHTTP_DOWNLOAD_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("path", FieldShape::String),
        ("host", FieldShape::String),
        (
            "headers",
            FieldShape::Record {
                key: &FieldShape::String,
                value: &FieldShape::String,
            },
        ),
        ("reuse-settings", XHTTP_REUSE_SHAPE),
        ("server", FieldShape::String),
        ("alpn", FieldShape::Array(&FieldShape::String)),
        ("fingerprint", FieldShape::String),
        ("certificate", FieldShape::String),
        ("private-key", FieldShape::String),
        ("servername", FieldShape::String),
        ("client-fingerprint", FieldShape::String),
        ("reality-opts", CLASH_REALITY_OPTS_SHAPE),
        ("ech-opts", CLASH_ECH_OPTS_SHAPE),
    ],
    extends: &[],
};

const XHTTP_OPTS_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("mode", FieldShape::String),
        ("path", FieldShape::String),
        ("host", FieldShape::String),
        (
            "headers",
            FieldShape::Record {
                key: &FieldShape::String,
                value: &FieldShape::String,
            },
        ),
        ("x-padding-bytes", CLASH_RANGE_SHAPE),
        ("x-padding-key", FieldShape::String),
        ("x-padding-header", FieldShape::String),
        ("x-padding-placement", FieldShape::String),
        ("x-padding-method", FieldShape::String),
        ("uplink-http-method", FieldShape::String),
        ("session-placement", FieldShape::String),
        ("session-key", FieldShape::String),
        ("seq-placement", FieldShape::String),
        ("seq-key", FieldShape::String),
        ("uplink-data-placement", FieldShape::String),
        ("uplink-data-key", FieldShape::String),
        ("uplink-chunk-size", CLASH_RANGE_SHAPE),
        ("sc-max-each-post-bytes", CLASH_RANGE_SHAPE),
        ("sc-min-posts-interval-ms", CLASH_RANGE_SHAPE),
        ("reuse-settings", XHTTP_REUSE_SHAPE),
        ("download-settings", XHTTP_DOWNLOAD_SHAPE),
    ],
    extends: &[],
};

/// String-preservation field shape for VLESS Clash proxies.
pub(super) const FIELD_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("network", FieldShape::String),
        ("flow", FieldShape::String),
        ("security", FieldShape::String),
        ("encryption", FieldShape::String),
        ("client-version", FieldShape::String),
        ("packet-encoding", FieldShape::String),
        ("xhttp-opts", XHTTP_OPTS_SHAPE),
    ],
    extends: &[&CLASH_PROXY_BASE_VMESS_OR_VLESS_SHAPE],
};

fn uses_tls(proxy: &Map<String, Value>, security: Option<&str>) -> bool {
    proxy.get("tls").and_then(Value::as_bool) == Some(true)
        || matches!(security, Some("tls" | "reality"))
        || proxy.get("reality-opts").is_some_and(|v| !v.is_null())
        || proxy.get("ech-opts").is_some_and(|v| !v.is_null())
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.filter(|s| !s.is_empty())
}

fn has_positive_upper_bound(value: Option<&Value>) -> bool {
    let Some(val) = value else {
        return false;
    };
    match val {
        Value::Number(num) => num.as_f64().is_some_and(|n| n > 0.0),
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return false;
            }
            let upper = trimmed.rsplit('-').next().unwrap_or("");
            upper
                .parse::<f64>()
                .is_ok_and(|num| num.is_finite() && num > 0.0)
        }
        _ => false,
    }
}

fn parse_positive_int(value: Option<&Value>, field: &str) -> Result<Option<Value>, ProtocolError> {
    let Some(val) = value.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let parsed = match val {
        Value::Number(num) => num
            .as_u64()
            .or_else(|| {
                num.as_i64()
                    .and_then(|int| (int > 0).then(|| int.unsigned_abs()))
            })
            .or_else(|| {
                let float = num.as_f64()?;
                if !float.is_finite() || float <= 0.0 || float.fract() != 0.0 {
                    return None;
                }
                format!("{float:.0}").parse::<u64>().ok()
            }),
        Value::String(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
                trimmed.parse::<u64>().ok()
            } else {
                None
            }
        }
        _ => None,
    };

    match parsed {
        Some(int) if int > 0 => Ok(Some(Value::Number(Number::from(int)))),
        _ => Err(ProtocolError::new(format!(
            "xhttp {field} must be a positive integer"
        ))),
    }
}

fn convert_reuse_settings(
    reuse: &Map<String, Value>,
    path: &str,
) -> Result<Map<String, Value>, ProtocolError> {
    let max_concurrency =
        optional_string_or_number(reuse, "max-concurrency", &format!("{path}.max-concurrency"))?;
    let max_connections =
        optional_string_or_number(reuse, "max-connections", &format!("{path}.max-connections"))?;
    let c_max_reuse_times = optional_string_or_number(
        reuse,
        "c-max-reuse-times",
        &format!("{path}.c-max-reuse-times"),
    )?;
    let h_max_request_times = optional_string_or_number(
        reuse,
        "h-max-request-times",
        &format!("{path}.h-max-request-times"),
    )?;
    let h_max_reusable_secs = optional_string_or_number(
        reuse,
        "h-max-reusable-secs",
        &format!("{path}.h-max-reusable-secs"),
    )?;
    let h_keep_alive_period = optional_int(
        reuse,
        "h-keep-alive-period",
        &format!("{path}.h-keep-alive-period"),
    )?;

    if has_positive_upper_bound(max_connections.as_ref())
        && has_positive_upper_bound(max_concurrency.as_ref())
    {
        return Err(ProtocolError::new(
            "xhttp reuse-settings cannot specify both max-connections and max-concurrency",
        ));
    }

    let mut out = Map::new();
    insert_if_some(&mut out, "max_concurrency", max_concurrency);
    insert_if_some(&mut out, "max_connections", max_connections);
    insert_if_some(&mut out, "c_max_reuse_times", c_max_reuse_times);
    insert_if_some(&mut out, "h_max_request_times", h_max_request_times);
    insert_if_some(&mut out, "h_max_reusable_secs", h_max_reusable_secs);
    insert_if_some(&mut out, "h_keep_alive_period", h_keep_alive_period);
    Ok(out)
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

fn build_download_tls(
    proxy: &Map<String, Value>,
    security: Option<&str>,
    download: &Map<String, Value>,
    download_tls: Option<bool>,
) -> Result<Option<Value>, ProtocolError> {
    let enabled = if download_tls == Some(false) {
        false
    } else {
        download_tls == Some(true)
            || download.get("reality-opts").is_some_and(|v| !v.is_null())
            || download.get("ech-opts").is_some_and(|v| !v.is_null())
            || uses_tls(proxy, security)
    };
    if !enabled {
        return Ok(None);
    }

    let mut merged = proxy.clone();
    override_if_present(&mut merged, download, "server", "server");
    override_if_present(&mut merged, download, "port", "port");
    override_if_present(&mut merged, download, "tls", "tls");
    // Download `servername` overrides both `sni` and `servername` to match the TS converter.
    override_if_present(&mut merged, download, "servername", "sni");
    override_if_present(&mut merged, download, "servername", "servername");
    override_if_present(
        &mut merged,
        download,
        "skip-cert-verify",
        "skip-cert-verify",
    );
    override_if_present(&mut merged, download, "alpn", "alpn");
    override_if_present(&mut merged, download, "fingerprint", "fingerprint");
    override_if_present(
        &mut merged,
        download,
        "client-fingerprint",
        "client-fingerprint",
    );
    override_if_present(&mut merged, download, "reality-opts", "reality-opts");
    override_if_present(&mut merged, download, "ech-opts", "ech-opts");
    override_if_present(&mut merged, download, "certificate", "certificate");
    override_if_present(&mut merged, download, "private-key", "private-key");

    Ok(Some(convert_tls(&merged)?))
}

struct XhttpMainContext<'a> {
    proxy: &'a Map<String, Value>,
    proxy_server: &'a str,
    proxy_port: &'a Value,
    security: Option<&'a str>,
    opts: &'a Map<String, Value>,
    mode: Option<&'a str>,
    main_host: Option<&'a str>,
    main_headers: Option<&'a Map<String, Value>>,
    main_xmux: Option<&'a Map<String, Value>>,
}

fn validate_xhttp_download_tls_fields(
    download: &Map<String, Value>,
    dl_path: &str,
) -> Result<(), ProtocolError> {
    optional_string_array(download, "alpn", &format!("{dl_path}.alpn"))?;
    optional_bool(
        download,
        "skip-cert-verify",
        &format!("{dl_path}.skip-cert-verify"),
    )?;
    optional_str(download, "fingerprint", &format!("{dl_path}.fingerprint"))?;
    optional_str(download, "certificate", &format!("{dl_path}.certificate"))?;
    optional_str(download, "private-key", &format!("{dl_path}.private-key"))?;
    optional_str(download, "servername", &format!("{dl_path}.servername"))?;
    optional_str(
        download,
        "client-fingerprint",
        &format!("{dl_path}.client-fingerprint"),
    )?;
    validate_reality_opts(download, &format!("{dl_path}.reality-opts"))?;
    validate_ech_opts(download, &format!("{dl_path}.ech-opts"))?;
    Ok(())
}

fn convert_xhttp_download(ctx: &XhttpMainContext<'_>) -> Result<Option<Value>, ProtocolError> {
    let dl_path = "xhttp-opts.download-settings";
    let Some(download) = optional_object(ctx.opts, "download-settings", dl_path)? else {
        return Ok(None);
    };
    if ctx.mode == Some("stream-one") {
        return Err(ProtocolError::new(
            "xhttp mode \"stream-one\" cannot be used with download-settings",
        ));
    }

    let dl_opts_path = optional_str(download, "path", &format!("{dl_path}.path"))?;
    let dl_host = optional_str(download, "host", &format!("{dl_path}.host"))?;
    let dl_raw_headers = optional_string_map(download, "headers", &format!("{dl_path}.headers"))?;
    let dl_reuse = optional_object(
        download,
        "reuse-settings",
        &format!("{dl_path}.reuse-settings"),
    )?;
    let dl_server = optional_str(download, "server", &format!("{dl_path}.server"))?;
    let dl_port = optional_number(download, "port", &format!("{dl_path}.port"))?;
    let dl_tls = optional_bool(download, "tls", &format!("{dl_path}.tls"))?;
    validate_xhttp_download_tls_fields(download, dl_path)?;

    let (dl_host_header, dl_headers_rest) = dl_raw_headers
        .as_ref()
        .map_or((None, None), strip_host_header);
    let xmux = match dl_reuse {
        Some(reuse) => Some(convert_reuse_settings(
            reuse,
            &format!("{dl_path}.reuse-settings"),
        )?),
        None => ctx.main_xmux.cloned(),
    };
    let server = dl_server.unwrap_or(ctx.proxy_server);
    let port = dl_port.unwrap_or_else(|| ctx.proxy_port.clone());
    let host = non_empty(dl_host)
        .or(dl_host_header.as_deref())
        .or(ctx.main_host);
    let path = dl_opts_path.or(optional_str(ctx.opts, "path", "xhttp-opts.path")?);
    let headers = if dl_raw_headers.is_some() {
        dl_headers_rest
    } else {
        ctx.main_headers.cloned()
    };
    let tls = build_download_tls(ctx.proxy, ctx.security, download, dl_tls)?;

    let mut out = Map::new();
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    out.insert("server_port".to_owned(), port);
    insert_str(&mut out, "host", host);
    insert_str(&mut out, "path", path);
    insert_if_some(&mut out, "headers", headers.map(Value::Object));
    insert_if_some(&mut out, "xmux", xmux.map(Value::Object));
    insert_if_some(&mut out, "tls", tls);
    Ok(Some(Value::Object(out)))
}

const XHTTP_STRING_FIELDS: &[(&str, &str)] = &[
    ("x-padding-key", "x_padding_key"),
    ("x-padding-header", "x_padding_header"),
    ("x-padding-placement", "x_padding_placement"),
    ("x-padding-method", "x_padding_method"),
    ("uplink-http-method", "uplink_http_method"),
    ("session-placement", "session_placement"),
    ("session-key", "session_key"),
    ("seq-placement", "seq_placement"),
    ("seq-key", "seq_key"),
    ("uplink-data-placement", "uplink_data_placement"),
    ("uplink-data-key", "uplink_data_key"),
];

fn convert_xhttp_transport(
    proxy: &Map<String, Value>,
    proxy_server: &str,
    proxy_port: &Value,
    security: Option<&str>,
    opts: Option<&Map<String, Value>>,
) -> Result<Value, ProtocolError> {
    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String("xhttp".to_owned()));
    let Some(opts) = opts else {
        return Ok(Value::Object(out));
    };

    let mode = optional_enum_str(opts, "mode", "xhttp-opts.mode", XHTTP_MODES)?;
    let path = optional_str(opts, "path", "xhttp-opts.path")?;
    let opt_host = optional_str(opts, "host", "xhttp-opts.host")?;
    let raw_headers = optional_string_map(opts, "headers", "xhttp-opts.headers")?;
    let no_grpc_header = optional_bool(opts, "no-grpc-header", "xhttp-opts.no-grpc-header")?;
    let x_padding_bytes =
        optional_string_or_number(opts, "x-padding-bytes", "xhttp-opts.x-padding-bytes")?;
    let x_padding_obfs_mode = optional_bool(
        opts,
        "x-padding-obfs-mode",
        "xhttp-opts.x-padding-obfs-mode",
    )?;
    let raw_uplink_chunk_size =
        optional_string_or_number(opts, "uplink-chunk-size", "xhttp-opts.uplink-chunk-size")?;
    let sc_max_each_post_bytes = optional_string_or_number(
        opts,
        "sc-max-each-post-bytes",
        "xhttp-opts.sc-max-each-post-bytes",
    )?;
    let sc_min_posts_interval_ms = optional_string_or_number(
        opts,
        "sc-min-posts-interval-ms",
        "xhttp-opts.sc-min-posts-interval-ms",
    )?;
    let reuse = optional_object(opts, "reuse-settings", "xhttp-opts.reuse-settings")?;

    let (main_host_header, main_headers_rest) =
        raw_headers.as_ref().map_or((None, None), strip_host_header);
    let main_host = non_empty(opt_host).or(main_host_header.as_deref());
    let uplink_chunk_size =
        parse_positive_int(raw_uplink_chunk_size.as_ref(), "uplink-chunk-size")?;
    let main_xmux = reuse
        .map(|reuse_obj| convert_reuse_settings(reuse_obj, "xhttp-opts.reuse-settings"))
        .transpose()?;

    let ctx = XhttpMainContext {
        proxy,
        proxy_server,
        proxy_port,
        security,
        opts,
        mode,
        main_host,
        main_headers: main_headers_rest.as_ref(),
        main_xmux: main_xmux.as_ref(),
    };
    let download = convert_xhttp_download(&ctx)?;

    insert_str(&mut out, "mode", mode);
    insert_str(&mut out, "host", main_host);
    insert_str(&mut out, "path", path);
    insert_if_some(&mut out, "headers", main_headers_rest.map(Value::Object));
    insert_bool(&mut out, "no_grpc_header", no_grpc_header);
    insert_if_some(&mut out, "x_padding_bytes", x_padding_bytes);
    insert_bool(&mut out, "x_padding_obfs_mode", x_padding_obfs_mode);
    for (src, dst) in XHTTP_STRING_FIELDS {
        let val = optional_str(opts, src, &format!("xhttp-opts.{src}"))?;
        insert_str(&mut out, dst, val);
    }
    insert_if_some(&mut out, "uplink_chunk_size", uplink_chunk_size);
    insert_if_some(&mut out, "sc_max_each_post_bytes", sc_max_each_post_bytes);
    insert_if_some(
        &mut out,
        "sc_min_posts_interval_ms",
        sc_min_posts_interval_ms,
    );
    insert_if_some(&mut out, "xmux", main_xmux.map(Value::Object));
    insert_if_some(&mut out, "download", download);
    Ok(Value::Object(out))
}

pub(super) fn convert(
    proxy: &Map<String, Value>,
    variant: SingboxVariant,
) -> Result<ConvertedProxy, ProtocolError> {
    let name = required_str(proxy, "name", "name")?;
    let server = required_str(proxy, "server", "server")?;
    let port = required_number(proxy, "port", "port")?;
    validate_dial_fields(proxy)?;
    validate_tls_fields(proxy)?;
    validate_transport_option_blocks(proxy)?;

    let uuid = required_str(proxy, "uuid", "uuid")?;
    let packet_encoding = optional_enum_str(
        proxy,
        "packet-encoding",
        "packet-encoding",
        PACKET_ENCODINGS,
    )?;
    let network = optional_enum_str(proxy, "network", "network", VLESS_NETWORKS)?;
    let raw_flow = optional_str(proxy, "flow", "flow")?;
    let security = optional_enum_str(proxy, "security", "security", VLESS_SECURITIES)?;
    let raw_encryption = optional_str(proxy, "encryption", "encryption")?;
    optional_str(proxy, "client-version", "client-version")?;
    let xhttp_opts = optional_object(proxy, "xhttp-opts", "xhttp-opts")?;

    let encryption = raw_encryption.filter(|val| !val.is_empty() && *val != "none");
    if encryption.is_some() && variant == SingboxVariant::Upstream {
        return Err(ProtocolError::new(
            "sing-box does not support VLESS encryption without --variant hiddify",
        ));
    }

    let transport = if network == Some("xhttp") || xhttp_opts.is_some() {
        if variant == SingboxVariant::Upstream {
            return Err(ProtocolError::new(
                "sing-box does not support the V2Ray transport \"xhttp\" without --variant hiddify",
            ));
        }
        Some(convert_xhttp_transport(
            proxy, server, &port, security, xhttp_opts,
        )?)
    } else {
        convert_transport(proxy)?
    };

    let multiplex = convert_multiplex(proxy.get("smux"))?;
    let tls = if uses_tls(proxy, security) {
        Some(convert_tls(proxy)?)
    } else {
        None
    };

    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String("vless".to_owned()));
    out.insert("tag".to_owned(), Value::String(name.to_owned()));
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    out.insert("server_port".to_owned(), port);
    insert_dial_fields(&mut out, proxy)?;
    insert_network_field(&mut out, proxy)?;
    out.insert("uuid".to_owned(), Value::String(uuid.to_owned()));
    // sing-box implements exactly one flow, so any present flow normalizes onto it.
    insert_str(&mut out, "flow", raw_flow.map(|_| VLESS_FLOW));
    insert_str(&mut out, "encryption", encryption);
    insert_str(&mut out, "packet_encoding", packet_encoding);
    insert_if_some(&mut out, "transport", transport);
    insert_if_some(&mut out, "multiplex", multiplex);
    insert_if_some(&mut out, "tls", tls);

    Ok(as_outbound(Value::Object(out)))
}
