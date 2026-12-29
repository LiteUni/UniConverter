//! V2Ray transport conversion helpers, including XHTTP and mKCP utilities for Hiddify.

use serde_json::{Map, Value};

use super::{
    CommonError, insert_if_some, optional_bool, optional_number, optional_object, optional_str,
    optional_string_array, optional_string_map,
};

/// Maps Clash `*-opts` transport blocks onto a sing-box transport object.
///
/// # Errors
///
/// Returns [`CommonError`] when a transport block or one of its fields has an invalid JSON type.
pub fn convert_transport(proxy: &Map<String, Value>) -> Result<Option<Value>, CommonError> {
    if let Some(http_opts) = optional_object(proxy, "http-opts", "http-opts")? {
        let mut out = Map::new();
        out.insert("type".to_owned(), Value::String("http".to_owned()));
        // sing-box accepts a single path whereas Clash provides a list.
        let path = optional_string_array(http_opts, "path", "http-opts.path")?
            .and_then(|paths| paths.into_iter().next())
            .map(Value::String);
        insert_if_some(&mut out, "path", path);
        insert_if_some(
            &mut out,
            "method",
            optional_str(http_opts, "method", "http-opts.method")?
                .map(|s| Value::String(s.to_owned())),
        );
        if let Some(raw_headers) = optional_object(http_opts, "headers", "http-opts.headers")? {
            let mut headers = Map::new();
            for (key, value) in raw_headers {
                let arr = value.as_array().ok_or_else(|| {
                    CommonError::field(&format!("http-opts.headers.{key}"), "expected array")
                })?;
                if let Some(first) = arr.first() {
                    let s = first.as_str().ok_or_else(|| {
                        CommonError::field(&format!("http-opts.headers.{key}.0"), "expected string")
                    })?;
                    headers.insert(key.clone(), Value::String(s.to_owned()));
                }
            }
            out.insert("headers".to_owned(), Value::Object(headers));
        }
        return Ok(Some(Value::Object(out)));
    }

    if let Some(h2_opts) = optional_object(proxy, "h2-opts", "h2-opts")? {
        let mut out = Map::new();
        out.insert("type".to_owned(), Value::String("http".to_owned()));
        insert_if_some(
            &mut out,
            "host",
            optional_string_array(h2_opts, "host", "h2-opts.host")?
                .map(|hosts| Value::Array(hosts.into_iter().map(Value::String).collect())),
        );
        insert_if_some(
            &mut out,
            "path",
            optional_str(h2_opts, "path", "h2-opts.path")?.map(|s| Value::String(s.to_owned())),
        );
        return Ok(Some(Value::Object(out)));
    }

    if let Some(ws_opts) = optional_object(proxy, "ws-opts", "ws-opts")? {
        let mut out = Map::new();
        let is_upgrade =
            optional_bool(ws_opts, "v2ray-http-upgrade", "ws-opts.v2ray-http-upgrade")?
                == Some(true);
        out.insert(
            "type".to_owned(),
            Value::String(if is_upgrade { "httpupgrade" } else { "ws" }.to_owned()),
        );
        insert_if_some(
            &mut out,
            "path",
            optional_str(ws_opts, "path", "ws-opts.path")?.map(|s| Value::String(s.to_owned())),
        );
        insert_if_some(
            &mut out,
            "headers",
            optional_string_map(ws_opts, "headers", "ws-opts.headers")?.map(Value::Object),
        );
        if !is_upgrade {
            insert_if_some(
                &mut out,
                "max_early_data",
                optional_number(ws_opts, "max-early-data", "ws-opts.max-early-data")?,
            );
            insert_if_some(
                &mut out,
                "early_data_header_name",
                optional_str(
                    ws_opts,
                    "early-data-header-name",
                    "ws-opts.early-data-header-name",
                )?
                .map(|s| Value::String(s.to_owned())),
            );
        }
        return Ok(Some(Value::Object(out)));
    }

    if let Some(grpc_opts) = optional_object(proxy, "grpc-opts", "grpc-opts")? {
        let mut out = Map::new();
        out.insert("type".to_owned(), Value::String("grpc".to_owned()));
        insert_if_some(
            &mut out,
            "service_name",
            optional_str(
                grpc_opts,
                "grpc-service-name",
                "grpc-opts.grpc-service-name",
            )?
            .map(|s| Value::String(s.to_owned())),
        );
        return Ok(Some(Value::Object(out)));
    }

    Ok(None)
}

/// Validates an XHTTP range field that accepts either a string or a number.
///
/// # Errors
///
/// Returns [`CommonError`] when `value` is neither a string nor a number.
pub fn validate_xhttp_range(value: &Value, field: &str) -> Result<Value, CommonError> {
    if value.is_string() || value.is_number() {
        Ok(value.clone())
    } else {
        Err(CommonError::field(field, "expected string or number"))
    }
}

/// Separates the first case-insensitive `Host` header from remaining XHTTP headers.
///
/// Returns `(host_header, remaining_headers)`, where `remaining_headers` is `None` when empty.
#[must_use]
pub fn strip_host_header(
    headers: &Map<String, Value>,
) -> (Option<String>, Option<Map<String, Value>>) {
    let mut host_header = None;
    let mut remaining = Map::new();
    for (key, value) in headers {
        if key.eq_ignore_ascii_case("host") {
            if host_header.is_none() {
                host_header = value.as_str().map(str::to_owned);
            }
        } else {
            remaining.insert(key.clone(), value.clone());
        }
    }
    let rest = (!remaining.is_empty()).then_some(remaining);
    (host_header, rest)
}

/// Maps a Clash mKCP header obfuscation name onto Hiddify sing-box's `mkcp-legacy` header value.
///
/// # Errors
///
/// Returns [`CommonError`] when `header` is not supported by Hiddify sing-box.
pub fn map_kcp_header(header: &str) -> Result<Option<&'static str>, CommonError> {
    match header.to_ascii_lowercase().as_str() {
        "" | "none" | "noop" => Ok(None),
        "wechat-video" | "wechat" => Ok(Some("wechat")),
        "srtp" => Ok(Some("srtp")),
        "utp" => Ok(Some("utp")),
        "dtls" => Ok(Some("dtls")),
        "wireguard" => Ok(Some("wireguard")),
        "dns" => Ok(Some("dns")),
        _ => Err(CommonError::new(format!(
            "Hiddify sing-box does not support mKCP header \"{header}\""
        ))),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            other => panic!("expected object, got {other}"),
        }
    }

    #[test]
    fn converts_http_h2_ws_httpupgrade_and_grpc() {
        assert_eq!(convert_transport(&object(json!({}))).unwrap(), None);

        assert_eq!(
            convert_transport(&object(json!({
                "http-opts": {
                    "path": ["/path1", "/path2"],
                    "method": "PUT",
                    "headers": { "X-Custom": ["value1"], "Empty": [] },
                }
            })))
            .unwrap(),
            Some(json!({
                "type": "http",
                "path": "/path1",
                "method": "PUT",
                "headers": { "X-Custom": "value1" },
            }))
        );

        assert_eq!(
            convert_transport(&object(json!({
                "h2-opts": { "host": ["h2.example.com"], "path": "/h2" }
            })))
            .unwrap(),
            Some(json!({ "type": "http", "host": ["h2.example.com"], "path": "/h2" }))
        );

        assert_eq!(
            convert_transport(&object(json!({
                "ws-opts": {
                    "path": "/ws",
                    "headers": { "Host": "ws.example.com" },
                    "max-early-data": 2048,
                    "early-data-header-name": "Sec-WebSocket-Protocol",
                }
            })))
            .unwrap(),
            Some(json!({
                "type": "ws",
                "path": "/ws",
                "headers": { "Host": "ws.example.com" },
                "max_early_data": 2048,
                "early_data_header_name": "Sec-WebSocket-Protocol",
            }))
        );

        assert_eq!(
            convert_transport(&object(json!({
                "ws-opts": {
                    "path": "/up",
                    "headers": { "Host": "up.example.com" },
                    "v2ray-http-upgrade": true,
                }
            })))
            .unwrap(),
            Some(json!({
                "type": "httpupgrade",
                "path": "/up",
                "headers": { "Host": "up.example.com" },
            }))
        );

        assert_eq!(
            convert_transport(&object(json!({
                "grpc-opts": { "grpc-service-name": "svc" }
            })))
            .unwrap(),
            Some(json!({ "type": "grpc", "service_name": "svc" }))
        );
    }

    #[test]
    fn maps_kcp_headers_and_strips_host_header() {
        assert_eq!(map_kcp_header("none").unwrap(), None);
        assert_eq!(map_kcp_header("wechat-video").unwrap(), Some("wechat"));
        assert_eq!(
            map_kcp_header("unknown").unwrap_err().to_string(),
            "Hiddify sing-box does not support mKCP header \"unknown\""
        );

        let (host, rest) = strip_host_header(&object(json!({
            "Host": "a.example",
            "host": "b.example",
            "X-Test": "1",
        })));
        assert_eq!(host.as_deref(), Some("a.example"));
        assert_eq!(rest.map(Value::Object), Some(json!({ "X-Test": "1" })));
    }
}
