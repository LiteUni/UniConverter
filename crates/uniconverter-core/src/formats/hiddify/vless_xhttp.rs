//! Bidirectional Hiddify `xhttp` transport codec (including `xmux` and `download` overrides).

use std::collections::BTreeMap;
use std::str::FromStr as _;

use serde_json::{Map, Value};

use crate::formats::singbox_common::{self as sb_common, tls as sb_tls};
use crate::ir::{
    RangeOrInt, Transport, VlessProxy, XhttpDownloadSettings, XhttpMode, XhttpReuseSettings,
    XhttpTransport,
};
use crate::wire::helpers::{self, FieldError};

fn strip_host_header(
    headers: BTreeMap<String, String>,
) -> (Option<String>, BTreeMap<String, String>) {
    let mut host = None;
    let mut remaining = BTreeMap::new();
    for (key, value) in headers {
        if key.eq_ignore_ascii_case("host") {
            if host.is_none() && !value.is_empty() {
                host = Some(value);
            }
        } else {
            remaining.insert(key, value);
        }
    }
    (host, remaining)
}

fn headers_to_value(headers: &BTreeMap<String, String>) -> Option<Value> {
    (!headers.is_empty()).then(|| {
        Value::Object(
            headers
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect(),
        )
    })
}

fn parse_xmux(obj: &Map<String, Value>, path: &str) -> Result<XhttpReuseSettings, FieldError> {
    let max_concurrency = sb_common::optional_range_or_int(
        obj,
        "max_concurrency",
        &format!("{path}.max_concurrency"),
    )?;
    let max_connections = sb_common::optional_range_or_int(
        obj,
        "max_connections",
        &format!("{path}.max_connections"),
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
            "xmux cannot specify both max_connections and max_concurrency",
        ));
    }

    Ok(XhttpReuseSettings {
        max_concurrency,
        max_connections,
        c_max_reuse_times: sb_common::optional_range_or_int(
            obj,
            "c_max_reuse_times",
            &format!("{path}.c_max_reuse_times"),
        )?,
        h_max_request_times: sb_common::optional_range_or_int(
            obj,
            "h_max_request_times",
            &format!("{path}.h_max_request_times"),
        )?,
        h_max_reusable_secs: sb_common::optional_range_or_int(
            obj,
            "h_max_reusable_secs",
            &format!("{path}.h_max_reusable_secs"),
        )?,
        h_keep_alive_period: helpers::optional_i64(
            obj,
            "h_keep_alive_period",
            &format!("{path}.h_keep_alive_period"),
        )?,
    })
}

fn emit_xmux(reuse: &XhttpReuseSettings, path: &str) -> Result<Value, FieldError> {
    if reuse
        .max_connections
        .as_ref()
        .is_some_and(RangeOrInt::is_positive_upper_bound)
        && reuse
            .max_concurrency
            .as_ref()
            .is_some_and(RangeOrInt::is_positive_upper_bound)
    {
        return Err(FieldError::field(
            path,
            "xhttp xmux cannot specify both max_connections and max_concurrency",
        ));
    }

    let mut out = Map::new();
    helpers::insert_if_some(
        &mut out,
        "max_concurrency",
        reuse
            .max_concurrency
            .as_ref()
            .map(sb_common::range_or_int_to_value),
    );
    helpers::insert_if_some(
        &mut out,
        "max_connections",
        reuse
            .max_connections
            .as_ref()
            .map(sb_common::range_or_int_to_value),
    );
    helpers::insert_if_some(
        &mut out,
        "c_max_reuse_times",
        reuse
            .c_max_reuse_times
            .as_ref()
            .map(sb_common::range_or_int_to_value),
    );
    helpers::insert_if_some(
        &mut out,
        "h_max_request_times",
        reuse
            .h_max_request_times
            .as_ref()
            .map(sb_common::range_or_int_to_value),
    );
    helpers::insert_if_some(
        &mut out,
        "h_max_reusable_secs",
        reuse
            .h_max_reusable_secs
            .as_ref()
            .map(sb_common::range_or_int_to_value),
    );
    helpers::insert_if_some(
        &mut out,
        "h_keep_alive_period",
        reuse.h_keep_alive_period.map(|v| Value::Number(v.into())),
    );
    Ok(Value::Object(out))
}

fn parse_download(
    obj: &Map<String, Value>,
    path: &str,
) -> Result<XhttpDownloadSettings, FieldError> {
    let server =
        helpers::optional_str(obj, "server", &format!("{path}.server"))?.map(str::to_owned);
    let port = helpers::optional_u16_port(obj, "server_port", &format!("{path}.server_port"))?;
    let opt_host = helpers::optional_str(obj, "host", &format!("{path}.host"))?
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let dl_path = helpers::optional_str(obj, "path", &format!("{path}.path"))?.map(str::to_owned);
    let raw_headers =
        helpers::optional_string_btree_map(obj, "headers", &format!("{path}.headers"))?
            .unwrap_or_default();
    let (host_header, headers) = strip_host_header(raw_headers);
    let reuse_settings = helpers::optional_object(obj, "xmux", &format!("{path}.xmux"))?
        .map(|xmux| parse_xmux(xmux, &format!("{path}.xmux")))
        .transpose()?;
    let tls = sb_tls::parse_tls_opt(obj, "tls", &format!("{path}.tls"))?;

    Ok(XhttpDownloadSettings {
        server,
        port,
        host: opt_host.or(host_header),
        path: dl_path,
        headers,
        reuse_settings,
        tls,
    })
}

fn emit_download(
    vless: &VlessProxy,
    xhttp: &XhttpTransport,
    download: &XhttpDownloadSettings,
) -> Result<Value, FieldError> {
    if xhttp.mode == Some(XhttpMode::StreamOne) {
        return Err(FieldError::new(
            "xhttp mode \"stream-one\" cannot be used with download settings",
        ));
    }
    let server = download.server.as_deref().unwrap_or(&vless.server);
    let port = download.port.unwrap_or(vless.port);
    let host = download
        .host
        .as_deref()
        .filter(|s| !s.is_empty())
        .or(xhttp.host.as_deref());
    let path = download.path.as_deref().or(xhttp.path.as_deref());
    let headers = if download.headers.is_empty() {
        &xhttp.headers
    } else {
        &download.headers
    };
    let xmux = download
        .reuse_settings
        .as_ref()
        .or(xhttp.reuse_settings.as_ref())
        .map(|reuse| emit_xmux(reuse, "transport.download.xmux"))
        .transpose()?;
    let tls = download
        .tls
        .as_ref()
        .filter(|dl_tls| dl_tls.enabled)
        .map(sb_tls::emit_tls);

    let mut out = Map::new();
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    out.insert("server_port".to_owned(), Value::Number(port.into()));
    sb_common::insert_str(&mut out, "host", host);
    sb_common::insert_str(&mut out, "path", path);
    helpers::insert_if_some(&mut out, "headers", headers_to_value(headers));
    helpers::insert_if_some(&mut out, "xmux", xmux);
    helpers::insert_if_some(&mut out, "tls", tls);
    Ok(Value::Object(out))
}

fn optional_owned_str(
    obj: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<String>, FieldError> {
    Ok(helpers::optional_str(obj, key, path)?.map(str::to_owned))
}

/// Parses a Hiddify `transport` object with `"type": "xhttp"`.
///
/// # Errors
///
/// Returns [`FieldError`] when any `xhttp`, `xmux`, or `download` field is invalid.
pub(super) fn parse_xhttp(obj: &Map<String, Value>) -> Result<Transport, FieldError> {
    let mode = helpers::optional_str(obj, "mode", "transport.mode")?
        .map(|raw| XhttpMode::from_str(raw).map_err(|msg| FieldError::field("transport.mode", msg)))
        .transpose()?;
    let path = optional_owned_str(obj, "path", "transport.path")?;
    let opt_host = helpers::optional_str(obj, "host", "transport.host")?
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let raw_headers = helpers::optional_string_btree_map(obj, "headers", "transport.headers")?
        .unwrap_or_default();
    let (host_header, headers) = strip_host_header(raw_headers);
    let uplink_chunk_size =
        helpers::optional_u64(obj, "uplink_chunk_size", "transport.uplink_chunk_size")?;
    if uplink_chunk_size == Some(0) {
        return Err(FieldError::field(
            "transport.uplink_chunk_size",
            "xhttp uplink_chunk_size must be a positive integer",
        ));
    }
    let reuse_settings = helpers::optional_object(obj, "xmux", "transport.xmux")?
        .map(|xmux| parse_xmux(xmux, "transport.xmux"))
        .transpose()?;
    let download_settings = helpers::optional_object(obj, "download", "transport.download")?
        .map(|dl| parse_download(dl, "transport.download"))
        .transpose()?;
    if mode == Some(XhttpMode::StreamOne) && download_settings.is_some() {
        return Err(FieldError::new(
            "xhttp mode \"stream-one\" cannot be used with download settings",
        ));
    }

    Ok(Transport::Xhttp(Box::new(XhttpTransport {
        mode,
        path,
        host: opt_host.or(host_header),
        headers,
        no_grpc_header: helpers::optional_bool(obj, "no_grpc_header", "transport.no_grpc_header")?,
        x_padding_bytes: sb_common::optional_range_or_int(
            obj,
            "x_padding_bytes",
            "transport.x_padding_bytes",
        )?,
        x_padding_obfs_mode: helpers::optional_bool(
            obj,
            "x_padding_obfs_mode",
            "transport.x_padding_obfs_mode",
        )?,
        x_padding_key: optional_owned_str(obj, "x_padding_key", "transport.x_padding_key")?,
        x_padding_header: optional_owned_str(
            obj,
            "x_padding_header",
            "transport.x_padding_header",
        )?,
        x_padding_placement: optional_owned_str(
            obj,
            "x_padding_placement",
            "transport.x_padding_placement",
        )?,
        x_padding_method: optional_owned_str(
            obj,
            "x_padding_method",
            "transport.x_padding_method",
        )?,
        uplink_http_method: optional_owned_str(
            obj,
            "uplink_http_method",
            "transport.uplink_http_method",
        )?,
        session_placement: optional_owned_str(
            obj,
            "session_placement",
            "transport.session_placement",
        )?,
        session_key: optional_owned_str(obj, "session_key", "transport.session_key")?,
        seq_placement: optional_owned_str(obj, "seq_placement", "transport.seq_placement")?,
        seq_key: optional_owned_str(obj, "seq_key", "transport.seq_key")?,
        uplink_data_placement: optional_owned_str(
            obj,
            "uplink_data_placement",
            "transport.uplink_data_placement",
        )?,
        uplink_data_key: optional_owned_str(obj, "uplink_data_key", "transport.uplink_data_key")?,
        uplink_chunk_size,
        sc_max_each_post_bytes: sb_common::optional_range_or_int(
            obj,
            "sc_max_each_post_bytes",
            "transport.sc_max_each_post_bytes",
        )?,
        sc_min_posts_interval_ms: sb_common::optional_range_or_int(
            obj,
            "sc_min_posts_interval_ms",
            "transport.sc_min_posts_interval_ms",
        )?,
        reuse_settings,
        download_settings,
    })))
}

/// Emits a Hiddify `xhttp` transport object.
///
/// # Errors
///
/// Returns [`FieldError`] when `uplink_chunk_size` is zero, `xmux` sets both `max_connections`
/// and `max_concurrency`, or `stream-one` is combined with `download_settings`.
pub(super) fn emit_xhttp(vless: &VlessProxy, xhttp: &XhttpTransport) -> Result<Value, FieldError> {
    if xhttp.uplink_chunk_size == Some(0) {
        return Err(FieldError::field(
            "transport.uplink_chunk_size",
            "xhttp uplink_chunk_size must be a positive integer",
        ));
    }
    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String("xhttp".to_owned()));
    sb_common::insert_str(&mut out, "mode", xhttp.mode.map(XhttpMode::as_str));
    sb_common::insert_str(&mut out, "host", xhttp.host.as_deref());
    sb_common::insert_str(&mut out, "path", xhttp.path.as_deref());
    helpers::insert_if_some(&mut out, "headers", headers_to_value(&xhttp.headers));
    sb_common::insert_bool(&mut out, "no_grpc_header", xhttp.no_grpc_header);
    helpers::insert_if_some(
        &mut out,
        "x_padding_bytes",
        xhttp
            .x_padding_bytes
            .as_ref()
            .map(sb_common::range_or_int_to_value),
    );
    sb_common::insert_bool(&mut out, "x_padding_obfs_mode", xhttp.x_padding_obfs_mode);
    sb_common::insert_str(&mut out, "x_padding_key", xhttp.x_padding_key.as_deref());
    sb_common::insert_str(
        &mut out,
        "x_padding_header",
        xhttp.x_padding_header.as_deref(),
    );
    sb_common::insert_str(
        &mut out,
        "x_padding_placement",
        xhttp.x_padding_placement.as_deref(),
    );
    sb_common::insert_str(
        &mut out,
        "x_padding_method",
        xhttp.x_padding_method.as_deref(),
    );
    sb_common::insert_str(
        &mut out,
        "uplink_http_method",
        xhttp.uplink_http_method.as_deref(),
    );
    sb_common::insert_str(
        &mut out,
        "session_placement",
        xhttp.session_placement.as_deref(),
    );
    sb_common::insert_str(&mut out, "session_key", xhttp.session_key.as_deref());
    sb_common::insert_str(&mut out, "seq_placement", xhttp.seq_placement.as_deref());
    sb_common::insert_str(&mut out, "seq_key", xhttp.seq_key.as_deref());
    sb_common::insert_str(
        &mut out,
        "uplink_data_placement",
        xhttp.uplink_data_placement.as_deref(),
    );
    sb_common::insert_str(
        &mut out,
        "uplink_data_key",
        xhttp.uplink_data_key.as_deref(),
    );
    helpers::insert_if_some(
        &mut out,
        "uplink_chunk_size",
        xhttp.uplink_chunk_size.map(|v| Value::Number(v.into())),
    );
    helpers::insert_if_some(
        &mut out,
        "sc_max_each_post_bytes",
        xhttp
            .sc_max_each_post_bytes
            .as_ref()
            .map(sb_common::range_or_int_to_value),
    );
    helpers::insert_if_some(
        &mut out,
        "sc_min_posts_interval_ms",
        xhttp
            .sc_min_posts_interval_ms
            .as_ref()
            .map(sb_common::range_or_int_to_value),
    );
    if let Some(reuse) = &xhttp.reuse_settings {
        out.insert("xmux".to_owned(), emit_xmux(reuse, "transport.xmux")?);
    }
    if let Some(download) = &xhttp.download_settings {
        out.insert(
            "download".to_owned(),
            emit_download(vless, xhttp, download)?,
        );
    }
    Ok(Value::Object(out))
}
