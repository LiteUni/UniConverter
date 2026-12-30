//! Bidirectional base V2Ray transport (`http`, `ws`, `httpupgrade`, `grpc`) and `multiplex`.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::formats::singbox_common as sb_common;
use crate::ir::{
    BrutalSpeed, GrpcTransport, H2Transport, Http1Transport, HttpUpgradeTransport,
    MultiplexOptions, MuxProtocol, Transport, WsTransport,
};
use crate::wire::helpers::{self, FieldError};

fn parse_string_or_list(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Vec<String>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    match value {
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    FieldError::field(&format!("{path}.{idx}"), "expected string")
                })?;
                out.push(s.to_owned());
            }
            Ok(out)
        }
        _ => Err(FieldError::field(
            path,
            "expected string or array of strings",
        )),
    }
}

fn parse_http_headers(
    map: &Map<String, Value>,
    path: &str,
) -> Result<BTreeMap<String, Vec<String>>, FieldError> {
    let Some(raw) = helpers::optional_object(map, "headers", path)? else {
        return Ok(BTreeMap::new());
    };
    let mut headers = BTreeMap::new();
    for (key, value) in raw {
        match value {
            Value::String(s) => {
                headers.insert(key.clone(), vec![s.clone()]);
            }
            Value::Array(items) => {
                let mut vals = Vec::with_capacity(items.len());
                for (idx, item) in items.iter().enumerate() {
                    let s = item.as_str().ok_or_else(|| {
                        FieldError::field(&format!("{path}.{key}.{idx}"), "expected string")
                    })?;
                    vals.push(s.to_owned());
                }
                headers.insert(key.clone(), vals);
            }
            _ => {
                return Err(FieldError::field(
                    &format!("{path}.{key}"),
                    "expected string or array of strings",
                ));
            }
        }
    }
    Ok(headers)
}

/// Parses a base sing-box V2Ray transport (`http`, `ws`, `httpupgrade`, `grpc`).
///
/// Returns `Ok(None)` when `transport_type` is not one of the four upstream transports so the
/// caller can delegate to dialect-specific hooks.
///
/// # Errors
///
/// Returns [`FieldError`] when a recognized transport contains malformed fields.
pub(crate) fn parse_base_transport(
    transport_type: &str,
    obj: &Map<String, Value>,
    path: &str,
) -> Result<Option<Transport>, FieldError> {
    match transport_type {
        "http" => {
            let hosts = parse_string_or_list(obj, "host", &format!("{path}.host"))?;
            let single_path =
                helpers::optional_str(obj, "path", &format!("{path}.path"))?.map(str::to_owned);
            let method =
                helpers::optional_str(obj, "method", &format!("{path}.method"))?.map(str::to_owned);
            let mut headers = parse_http_headers(obj, &format!("{path}.headers"))?;

            if method.is_none() && headers.is_empty() && !hosts.is_empty() {
                return Ok(Some(Transport::H2(H2Transport {
                    hosts,
                    path: single_path,
                })));
            }
            if !hosts.is_empty() && !headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
                headers.insert("Host".to_owned(), hosts);
            }
            Ok(Some(Transport::RawHttp(Http1Transport {
                method,
                paths: single_path.into_iter().collect(),
                headers,
            })))
        }
        "ws" => {
            let ws_path =
                helpers::optional_str(obj, "path", &format!("{path}.path"))?.map(str::to_owned);
            let headers =
                helpers::optional_string_btree_map(obj, "headers", &format!("{path}.headers"))?
                    .unwrap_or_default();
            let max_early_data =
                helpers::optional_u32(obj, "max_early_data", &format!("{path}.max_early_data"))?;
            let early_data_header_name = helpers::optional_str(
                obj,
                "early_data_header_name",
                &format!("{path}.early_data_header_name"),
            )?
            .map(str::to_owned);
            Ok(Some(Transport::Ws(WsTransport {
                path: ws_path,
                headers,
                max_early_data,
                early_data_header_name,
            })))
        }
        "httpupgrade" => {
            let up_path =
                helpers::optional_str(obj, "path", &format!("{path}.path"))?.map(str::to_owned);
            let mut headers =
                helpers::optional_string_btree_map(obj, "headers", &format!("{path}.headers"))?
                    .unwrap_or_default();
            if let Some(host) = helpers::optional_str(obj, "host", &format!("{path}.host"))?
                && !headers.keys().any(|k| k.eq_ignore_ascii_case("host"))
            {
                headers.insert("Host".to_owned(), host.to_owned());
            }
            Ok(Some(Transport::HttpUpgrade(HttpUpgradeTransport {
                path: up_path,
                headers,
                fast_open: None,
            })))
        }
        "grpc" => {
            let service_name =
                helpers::optional_str(obj, "service_name", &format!("{path}.service_name"))?
                    .map(str::to_owned);
            Ok(Some(Transport::Grpc(GrpcTransport {
                service_name,
                authority: None,
                multi_mode: None,
            })))
        }
        _ => Ok(None),
    }
}

/// Emits a base sing-box V2Ray transport (`http`, `ws`, `httpupgrade`, `grpc`).
///
/// Returns `None` for dialect-specific transports (`xhttp`, `kcp`).
pub(crate) fn emit_base_transport(transport: &Transport) -> Option<Value> {
    let mut out = Map::new();
    match transport {
        Transport::RawHttp(http) => {
            out.insert("type".to_owned(), Value::String("http".to_owned()));
            sb_common::insert_str(&mut out, "path", http.paths.first().map(String::as_str));
            sb_common::insert_str(&mut out, "method", http.method.as_deref());
            if !http.headers.is_empty() {
                let mut headers = Map::new();
                for (key, values) in &http.headers {
                    if let Some(first) = values.first() {
                        headers.insert(key.clone(), Value::String(first.clone()));
                    }
                }
                if !headers.is_empty() {
                    out.insert("headers".to_owned(), Value::Object(headers));
                }
            }
        }
        Transport::H2(h2) => {
            out.insert("type".to_owned(), Value::String("http".to_owned()));
            sb_common::insert_string_array(&mut out, "host", &h2.hosts);
            sb_common::insert_str(&mut out, "path", h2.path.as_deref());
        }
        Transport::Ws(ws) => {
            out.insert("type".to_owned(), Value::String("ws".to_owned()));
            sb_common::insert_str(&mut out, "path", ws.path.as_deref());
            emit_string_btree_headers(&mut out, &ws.headers);
            helpers::insert_if_some(
                &mut out,
                "max_early_data",
                ws.max_early_data.map(|n| Value::Number(n.into())),
            );
            sb_common::insert_str(
                &mut out,
                "early_data_header_name",
                ws.early_data_header_name.as_deref(),
            );
        }
        Transport::HttpUpgrade(up) => {
            out.insert("type".to_owned(), Value::String("httpupgrade".to_owned()));
            sb_common::insert_str(&mut out, "path", up.path.as_deref());
            emit_string_btree_headers(&mut out, &up.headers);
        }
        Transport::Grpc(grpc) => {
            out.insert("type".to_owned(), Value::String("grpc".to_owned()));
            sb_common::insert_str(&mut out, "service_name", grpc.service_name.as_deref());
        }
        Transport::Xhttp(_) | Transport::Mkcp(_) => return None,
    }
    Some(Value::Object(out))
}

fn emit_string_btree_headers(out: &mut Map<String, Value>, headers: &BTreeMap<String, String>) {
    if headers.is_empty() {
        return;
    }
    let map = headers
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    out.insert("headers".to_owned(), Value::Object(map));
}

/// Parses a sing-box/Hiddify `multiplex` object into [`MultiplexOptions`].
///
/// # Errors
///
/// Returns [`FieldError`] when `multiplex` or any recognized subfield has an invalid type or value.
pub(crate) fn parse_multiplex(
    map: &Map<String, Value>,
) -> Result<Option<MultiplexOptions>, FieldError> {
    let Some(obj) = helpers::optional_object(map, "multiplex", "multiplex")? else {
        return Ok(None);
    };
    if helpers::optional_bool(obj, "enabled", "multiplex.enabled")? != Some(true) {
        return Ok(None);
    }

    let protocol = match helpers::optional_str(obj, "protocol", "multiplex.protocol")? {
        Some("smux") => Some(MuxProtocol::Smux),
        Some("yamux") => Some(MuxProtocol::Yamux),
        Some("h2mux") => Some(MuxProtocol::H2Mux),
        Some(other) => {
            return Err(FieldError::field(
                "multiplex.protocol",
                format!("unsupported multiplex protocol \"{other}\""),
            ));
        }
        None => None,
    };

    let brutal = if let Some(brutal_obj) =
        helpers::optional_object(obj, "brutal", "multiplex.brutal")?
        && helpers::optional_bool(brutal_obj, "enabled", "multiplex.brutal.enabled")? == Some(true)
    {
        let up_mbps =
            helpers::optional_u64(brutal_obj, "up_mbps", "multiplex.brutal.up_mbps")?.unwrap_or(0);
        let down_mbps =
            helpers::optional_u64(brutal_obj, "down_mbps", "multiplex.brutal.down_mbps")?
                .unwrap_or(0);
        Some(BrutalSpeed { up_mbps, down_mbps })
    } else {
        None
    };

    Ok(Some(MultiplexOptions {
        protocol,
        max_connections: helpers::optional_u32(
            obj,
            "max_connections",
            "multiplex.max_connections",
        )?,
        min_streams: helpers::optional_u32(obj, "min_streams", "multiplex.min_streams")?,
        max_streams: helpers::optional_u32(obj, "max_streams", "multiplex.max_streams")?,
        padding: helpers::optional_bool(obj, "padding", "multiplex.padding")?,
        brutal,
        concurrency: None,
        xudp_concurrency: None,
        xudp_proxy_udp443: None,
    }))
}

/// Serializes [`MultiplexOptions`] into a sing-box/Hiddify `multiplex` JSON object.
pub(crate) fn emit_multiplex(mux: &MultiplexOptions) -> Option<Value> {
    let has_singbox_fields = mux.protocol.is_some()
        || mux.max_connections.is_some()
        || mux.min_streams.is_some()
        || mux.max_streams.is_some()
        || mux.padding.is_some()
        || mux.brutal.is_some();
    // Skip Xray's `-1` disable sentinel when no sing-box multiplex fields are set.
    if !has_singbox_fields && mux.concurrency.is_some_and(|c| c < 0) {
        return None;
    }

    let mut out = Map::new();
    out.insert("enabled".to_owned(), Value::Bool(true));
    if let Some(protocol) = mux.protocol {
        let name = match protocol {
            MuxProtocol::Smux => "smux",
            MuxProtocol::Yamux => "yamux",
            MuxProtocol::H2Mux => "h2mux",
        };
        out.insert("protocol".to_owned(), Value::String(name.to_owned()));
    }
    helpers::insert_if_some(
        &mut out,
        "max_connections",
        mux.max_connections.map(|n| Value::Number(n.into())),
    );
    helpers::insert_if_some(
        &mut out,
        "min_streams",
        mux.min_streams.map(|n| Value::Number(n.into())),
    );
    helpers::insert_if_some(
        &mut out,
        "max_streams",
        mux.max_streams.map(|n| Value::Number(n.into())),
    );
    sb_common::insert_bool(&mut out, "padding", mux.padding);
    if let Some(brutal) = mux.brutal {
        let mut brutal_out = Map::new();
        brutal_out.insert("enabled".to_owned(), Value::Bool(true));
        brutal_out.insert("up_mbps".to_owned(), Value::Number(brutal.up_mbps.into()));
        brutal_out.insert(
            "down_mbps".to_owned(),
            Value::Number(brutal.down_mbps.into()),
        );
        out.insert("brutal".to_owned(), Value::Object(brutal_out));
    }
    Some(Value::Object(out))
}
