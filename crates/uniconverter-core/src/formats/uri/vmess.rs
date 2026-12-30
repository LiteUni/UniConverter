//! VMess share URI (`vmess://`) parser (v2rayN Base64 JSON v2 and query-style) and emitter.

use std::collections::BTreeMap;
use std::str::FromStr as _;

use serde_json::{Map, Value};

use crate::formats::uri::common::{self, ParsedUri};
use crate::formats::uri::tls_transport;
use crate::ir::{
    EchOptions, GrpcTransport, H2Transport, Http1Transport, HttpUpgradeTransport, IrNode,
    IrProtocol, MkcpTransport, TlsOptions, Transport, VmessProxy, WsTransport, XhttpMode,
    XhttpTransport, ech_pem_to_base64, format_sha256_hex,
};
use crate::wire::base64_text::{self, MAX_BASE64_OUTPUT_BYTES};
use crate::wire::{helpers, json};

pub(crate) fn parse(raw: &str) -> Result<Vec<IrNode>, &'static str> {
    let rest = raw
        .split_once("://")
        .map(|(_, body)| body)
        .ok_or("missing scheme separator")?;
    let (before_hash, raw_fragment) = rest
        .split_once('#')
        .map_or((rest, None), |(l, r)| (l, Some(r)));
    let (before_query, _) = before_hash
        .split_once('?')
        .map_or((before_hash, None), |(l, r)| (l, Some(r)));

    if before_query.contains('@') {
        return parse_query_style(raw);
    }

    let fallback_tag = raw_fragment
        .map(common::percent_decode)
        .transpose()?
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty());
    parse_base64_json(before_hash, fallback_tag)
}

fn parse_query_style(raw: &str) -> Result<Vec<IrNode>, &'static str> {
    let parsed = ParsedUri::parse(raw, false)?;
    let raw_uuid = parsed.raw_userinfo.as_deref().ok_or("missing VMess uuid")?;
    let uuid = common::percent_decode(raw_uuid)?;
    if uuid.is_empty() {
        return Err("missing VMess uuid");
    }
    let alter_id = parsed.query.get_u32_any(&["alterId", "aid"])?.unwrap_or(0);
    let security_param = parsed.query.get("security");
    let security_is_tls_mode = security_param.is_some_and(|val| {
        matches!(
            val.to_ascii_lowercase().as_str(),
            "none" | "tls" | "reality"
        )
    });
    let tls_security = security_param.filter(|_| security_is_tls_mode);
    let cipher = parsed
        .query
        .get_any(&["scy", "encryption"])
        .or_else(|| security_param.filter(|_| !security_is_tls_mode))
        .unwrap_or("auto")
        .to_owned();
    let packet_encoding = parsed
        .query
        .get_any(&["packetEncoding", "packet_encoding"])
        .map(str::to_owned);
    let tls = tls_transport::parse_tls_query_with_security(&parsed.query, false, tls_security)?;
    let transport = tls_transport::parse_transport_query(&parsed.query)?;

    let tag = parsed.tag_or_default("vmess");
    Ok(vec![IrNode::new(
        tag,
        IrProtocol::Vmess(Box::new(VmessProxy {
            server: parsed.host,
            port: parsed.port,
            uuid,
            alter_id,
            cipher,
            global_padding: None,
            authenticated_length: None,
            packet_encoding,
            transport,
            tls,
            multiplex: None,
        })),
    )])
}

fn parse_base64_json(
    encoded: &str,
    fallback_tag: Option<String>,
) -> Result<Vec<IrNode>, &'static str> {
    let decoded = base64_text::decode_utf8(encoded, MAX_BASE64_OUTPUT_BYTES)
        .map_err(|_err| "invalid VMess Base64 payload")?;
    let value = json::parse_json(&decoded).map_err(|_err| "invalid VMess JSON payload")?;
    let obj = value
        .as_object()
        .ok_or("VMess JSON payload must be an object")?;

    let server = required_nonempty_str(obj, "add", "missing VMess server")?;
    let port = parse_json_port(obj, "port")?;
    let uuid = required_nonempty_str(obj, "id", "missing VMess uuid")?;
    let alter_id = parse_optional_u32(obj, "aid")?.unwrap_or(0);
    let cipher = optional_nonempty_str(obj, "scy").unwrap_or_else(|| "auto".to_owned());
    let packet_encoding = optional_nonempty_str(obj, "packetEncoding");

    let tag = optional_nonempty_str(obj, "ps")
        .or(fallback_tag)
        .unwrap_or_else(|| format!("vmess-{}", common::format_host_port(&server, port)));

    let tls = parse_json_tls(obj)?;
    let transport = parse_json_transport(obj)?;

    Ok(vec![IrNode::new(
        tag,
        IrProtocol::Vmess(Box::new(VmessProxy {
            server,
            port,
            uuid,
            alter_id,
            cipher,
            global_padding: None,
            authenticated_length: None,
            packet_encoding,
            transport,
            tls,
            multiplex: None,
        })),
    )])
}

fn parse_json_tls(obj: &Map<String, Value>) -> Result<Option<TlsOptions>, &'static str> {
    let tls_field = optional_nonempty_str(obj, "tls").map(|s| s.to_ascii_lowercase());
    let enabled = match tls_field.as_deref() {
        Some("tls") => true,
        Some("none") | None => false,
        Some(_) => return Err("unsupported VMess tls value"),
    };
    let server_name = optional_nonempty_str(obj, "sni");
    let utls_fingerprint = optional_nonempty_str(obj, "fp");
    let alpn = optional_nonempty_str(obj, "alpn").map_or_default(|raw| common::split_csv(&raw));
    let insecure = parse_optional_bool_like(obj, "insecure")?
        .or(parse_optional_bool_like(obj, "allowInsecure")?)
        .unwrap_or(false);
    let pinned_cert_sha256 = if let Some(pin_raw) = optional_nonempty_str(obj, "pinSHA256") {
        common::split_csv(&pin_raw)
            .into_iter()
            .map(|item| tls_transport::parse_sha256_pin(&item))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        Vec::new()
    };
    let ech = optional_nonempty_str(obj, "ech").map(|raw| EchOptions {
        config_base64: ech_pem_to_base64(&raw).or(Some(raw)),
        query_server_name: None,
    });

    if !enabled
        && server_name.is_none()
        && utls_fingerprint.is_none()
        && alpn.is_empty()
        && !insecure
        && pinned_cert_sha256.is_empty()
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
        reality: None,
        ech,
    }))
}

fn parse_json_transport(obj: &Map<String, Value>) -> Result<Option<Transport>, &'static str> {
    let net = optional_nonempty_str(obj, "net")
        .map_or_else(|| "tcp".to_owned(), |s| s.to_ascii_lowercase());
    let header_type = optional_nonempty_str(obj, "type").map(|s| s.to_ascii_lowercase());
    let host = optional_nonempty_str(obj, "host");
    let path = optional_nonempty_str(obj, "path");

    match net.as_str() {
        "tcp" | "raw" => Ok(parse_json_raw_transport(header_type.as_deref(), host, path)),
        "http" | "h2" => Ok(Some(Transport::H2(H2Transport {
            hosts: host.map_or_default(|h| common::split_csv(&h)),
            path,
        }))),
        "ws" => Ok(Some(Transport::Ws(WsTransport {
            path,
            headers: host_header_map(host),
            max_early_data: None,
            early_data_header_name: None,
        }))),
        "httpupgrade" => Ok(Some(Transport::HttpUpgrade(HttpUpgradeTransport {
            path,
            headers: host_header_map(host),
            fast_open: None,
        }))),
        "grpc" => parse_json_grpc_transport(obj, header_type.as_deref(), host, path),
        "xhttp" | "splithttp" => parse_json_xhttp_transport(obj, host, path),
        "kcp" | "mkcp" => {
            let header = match header_type.as_deref() {
                Some("none") | None => None,
                Some(name) => Some(tls_transport::parse_mkcp_header(name)?),
            };
            Ok(Some(Transport::Mkcp(MkcpTransport {
                header,
                seed: optional_nonempty_str(obj, "seed").or(path),
                ..MkcpTransport::default()
            })))
        }
        _ => Err("unsupported VMess transport"),
    }
}

fn parse_json_raw_transport(
    header_type: Option<&str>,
    host: Option<String>,
    path: Option<String>,
) -> Option<Transport> {
    if header_type != Some("http") {
        return None;
    }
    let mut headers = BTreeMap::new();
    if let Some(h) = host {
        headers.insert("Host".to_owned(), common::split_csv(&h));
    }
    Some(Transport::RawHttp(Http1Transport {
        method: None,
        paths: path.map_or_default(|p| common::split_csv(&p)),
        headers,
    }))
}

fn host_header_map(host: Option<String>) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    if let Some(h) = host {
        headers.insert("Host".to_owned(), h);
    }
    headers
}

fn parse_json_grpc_transport(
    obj: &Map<String, Value>,
    header_type: Option<&str>,
    host: Option<String>,
    path: Option<String>,
) -> Result<Option<Transport>, &'static str> {
    let multi_mode = match header_type {
        Some("multi") => Some(true),
        Some("gun" | "none") | None => match optional_nonempty_str(obj, "mode")
            .map(|m| m.to_ascii_lowercase())
            .as_deref()
        {
            Some("multi") => Some(true),
            Some("gun") => Some(false),
            Some(_) => return Err("unsupported grpc mode"),
            None => None,
        },
        Some(_) => return Err("unsupported grpc mode"),
    };
    Ok(Some(Transport::Grpc(GrpcTransport {
        service_name: optional_nonempty_str(obj, "serviceName").or(path),
        authority: optional_nonempty_str(obj, "authority").or(host),
        multi_mode,
    })))
}

fn parse_json_xhttp_transport(
    obj: &Map<String, Value>,
    host: Option<String>,
    path: Option<String>,
) -> Result<Option<Transport>, &'static str> {
    let mut xhttp = XhttpTransport {
        path,
        host,
        ..XhttpTransport::default()
    };
    if let Some(mode_raw) = optional_nonempty_str(obj, "mode") {
        xhttp.mode = Some(XhttpMode::from_str(&mode_raw).map_err(|_err| "unsupported xhttp mode")?);
    }
    if let Some(extra_val) = obj.get("extra").filter(|v| !v.is_null()) {
        let extra_str = match extra_val {
            Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
            Value::Object(_) => serde_json::to_string(extra_val).ok(),
            _ => None,
        };
        if let Some(extra_raw) = extra_str {
            tls_transport::apply_xhttp_extra(&mut xhttp, &extra_raw)?;
        }
    }
    Ok(Some(Transport::Xhttp(Box::new(xhttp))))
}

pub(crate) fn emit(node: &IrNode, proxy: &VmessProxy, warnings: &mut Vec<String>) -> String {
    let mut obj = Map::new();
    obj.insert("v".to_owned(), Value::String("2".to_owned()));
    obj.insert("ps".to_owned(), Value::String(node.tag.clone()));
    obj.insert("add".to_owned(), Value::String(proxy.server.clone()));
    obj.insert("port".to_owned(), Value::String(proxy.port.to_string()));
    obj.insert("id".to_owned(), Value::String(proxy.uuid.clone()));
    obj.insert("aid".to_owned(), Value::String(proxy.alter_id.to_string()));
    obj.insert("scy".to_owned(), Value::String(proxy.cipher.clone()));

    emit_vmess_transport(&mut obj, &node.tag, proxy.transport.as_ref(), warnings);
    emit_vmess_tls(&mut obj, &node.tag, proxy.tls.as_ref(), warnings);
    if let Some(pe) = &proxy.packet_encoding {
        obj.insert("packetEncoding".to_owned(), Value::String(pe.clone()));
    }
    if proxy.multiplex.is_some() {
        warnings.push(format!(
            "node \"{}\": omitted multiplex settings not representable in VMess URI",
            node.tag
        ));
    }

    let encoded_json = serde_json::to_string(&Value::Object(obj)).unwrap_or_default();
    let b64 = base64_text::encode_standard(encoded_json.as_bytes());
    let mut uri = String::with_capacity(8 + b64.len());
    uri.push_str("vmess://");
    uri.push_str(&b64);
    uri
}

fn emit_vmess_transport(
    obj: &mut Map<String, Value>,
    tag: &str,
    transport: Option<&Transport>,
    warnings: &mut Vec<String>,
) {
    let (net, header_type, host, path) = match transport {
        None => ("tcp", "none", String::new(), String::new()),
        Some(Transport::RawHttp(http)) => {
            if http.method.is_some() || http.headers.keys().any(|k| !k.eq_ignore_ascii_case("host"))
            {
                warnings.push(format!(
                    "node \"{tag}\": omitted extra HTTP/1.1 transport method/headers in VMess URI"
                ));
            }
            let host = tls_transport::find_header_ci_vec(&http.headers, "host")
                .map_or_default(|hosts| hosts.join(","));
            ("tcp", "http", host, http.paths.join(","))
        }
        Some(Transport::H2(h2)) => (
            "h2",
            "none",
            h2.hosts.join(","),
            h2.path.clone().unwrap_or_default(),
        ),
        Some(Transport::Ws(ws)) => {
            if ws.max_early_data.is_some()
                || ws.early_data_header_name.is_some()
                || ws.headers.keys().any(|k| !k.eq_ignore_ascii_case("host"))
            {
                warnings.push(format!(
                    "node \"{tag}\": omitted extra WebSocket headers/early-data options in VMess URI"
                ));
            }
            let host = tls_transport::find_header_ci(&ws.headers, "host")
                .unwrap_or("")
                .to_owned();
            ("ws", "none", host, ws.path.clone().unwrap_or_default())
        }
        Some(Transport::HttpUpgrade(up)) => {
            if up.fast_open.is_some() || up.headers.keys().any(|k| !k.eq_ignore_ascii_case("host"))
            {
                warnings.push(format!(
                    "node \"{tag}\": omitted extra HTTPUpgrade headers/fast_open options in VMess URI"
                ));
            }
            let host = tls_transport::find_header_ci(&up.headers, "host")
                .unwrap_or("")
                .to_owned();
            (
                "httpupgrade",
                "none",
                host,
                up.path.clone().unwrap_or_default(),
            )
        }
        Some(Transport::Grpc(grpc)) => {
            let mode = match grpc.multi_mode {
                Some(true) => "multi",
                Some(false) => "gun",
                None => "none",
            };
            (
                "grpc",
                mode,
                grpc.authority.clone().unwrap_or_default(),
                grpc.service_name.clone().unwrap_or_default(),
            )
        }
        Some(Transport::Xhttp(xhttp)) => {
            if let Some(mode) = xhttp.mode {
                obj.insert("mode".to_owned(), Value::String(mode.as_str().to_owned()));
            }
            if let Some(extra) = tls_transport::serialize_xhttp_extra(xhttp) {
                obj.insert("extra".to_owned(), Value::String(extra));
            }
            if xhttp.download_settings.is_some() {
                warnings.push(format!(
                    "node \"{tag}\": omitted XHTTP download_settings not representable in VMess URI"
                ));
            }
            (
                "xhttp",
                "none",
                xhttp.host.clone().unwrap_or_default(),
                xhttp.path.clone().unwrap_or_default(),
            )
        }
        Some(Transport::Mkcp(kcp)) => {
            let header = kcp.header.map_or("none", |h| h.as_clash_str());
            (
                "kcp",
                header,
                String::new(),
                kcp.seed.clone().unwrap_or_default(),
            )
        }
    };

    obj.insert("net".to_owned(), Value::String(net.to_owned()));
    obj.insert("type".to_owned(), Value::String(header_type.to_owned()));
    obj.insert("host".to_owned(), Value::String(host));
    obj.insert("path".to_owned(), Value::String(path));
}

fn emit_vmess_tls(
    obj: &mut Map<String, Value>,
    tag: &str,
    tls: Option<&TlsOptions>,
    warnings: &mut Vec<String>,
) {
    let Some(opts) = tls else {
        insert_empty_vmess_tls(obj);
        return;
    };
    if opts.client_identity.is_some() {
        warnings.push(format!(
            "node \"{tag}\": omitted mTLS client_identity not representable in VMess URI"
        ));
    }
    if !opts.ca_certificate_pem.is_empty() {
        warnings.push(format!(
            "node \"{tag}\": omitted custom ca_certificate_pem not representable in VMess URI"
        ));
    }
    if !opts.enabled {
        insert_empty_vmess_tls(obj);
        return;
    }

    obj.insert("tls".to_owned(), Value::String("tls".to_owned()));
    obj.insert(
        "sni".to_owned(),
        Value::String(opts.server_name.clone().unwrap_or_default()),
    );
    obj.insert("alpn".to_owned(), Value::String(opts.alpn.join(",")));
    obj.insert(
        "fp".to_owned(),
        Value::String(opts.utls_fingerprint.clone().unwrap_or_default()),
    );
    if opts.insecure {
        obj.insert("insecure".to_owned(), Value::String("1".to_owned()));
    }
    if !opts.pinned_cert_sha256.is_empty() {
        let pins: Vec<String> = opts
            .pinned_cert_sha256
            .iter()
            .map(format_sha256_hex)
            .collect();
        obj.insert("pinSHA256".to_owned(), Value::String(pins.join(",")));
    }
    if let Some(ech) = &opts.ech {
        if let Some(cfg) = &ech.config_base64 {
            obj.insert("ech".to_owned(), Value::String(cfg.clone()));
        }
        if ech.query_server_name.is_some() {
            warnings.push(format!(
                "node \"{tag}\": omitted ech.query_server_name not representable in VMess URI"
            ));
        }
    }
    if opts.reality.is_some() {
        warnings.push(format!(
            "node \"{tag}\": omitted REALITY settings not representable in VMess URI"
        ));
    }
}

fn insert_empty_vmess_tls(obj: &mut Map<String, Value>) {
    obj.insert("tls".to_owned(), Value::String(String::new()));
    obj.insert("sni".to_owned(), Value::String(String::new()));
    obj.insert("alpn".to_owned(), Value::String(String::new()));
    obj.insert("fp".to_owned(), Value::String(String::new()));
}

fn optional_nonempty_str(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn required_nonempty_str(
    map: &Map<String, Value>,
    key: &str,
    err: &'static str,
) -> Result<String, &'static str> {
    optional_nonempty_str(map, key).ok_or(err)
}

fn parse_json_port(map: &Map<String, Value>, key: &str) -> Result<u16, &'static str> {
    let val = map.get(key).ok_or("missing VMess port")?;
    let port = match val {
        Value::String(s) => s
            .trim()
            .parse::<u16>()
            .map_err(|_err| "invalid VMess port")?,
        Value::Number(_) => helpers::parse_u64_exact(val)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or("invalid VMess port")?,
        _ => return Err("invalid VMess port"),
    };
    if port == 0 {
        return Err("port must be in 1..=65535");
    }
    Ok(port)
}

fn parse_optional_u32(map: &Map<String, Value>, key: &str) -> Result<Option<u32>, &'static str> {
    let Some(val) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match val {
        Value::String(s) if s.trim().is_empty() => Ok(None),
        Value::String(s) => s
            .trim()
            .parse::<u32>()
            .map(Some)
            .map_err(|_err| "invalid VMess integer field"),
        Value::Number(_) => helpers::parse_u64_exact(val)
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or("invalid VMess integer field"),
        _ => Err("invalid VMess integer field"),
    }
}

fn parse_optional_bool_like(
    map: &Map<String, Value>,
    key: &str,
) -> Result<Option<bool>, &'static str> {
    let Some(val) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match val {
        Value::Bool(b) => Ok(Some(*b)),
        Value::String(s) if s.trim().is_empty() => Ok(None),
        Value::String(s) => common::parse_bool(s).map(Some),
        Value::Number(_) => match helpers::parse_u64_exact(val) {
            Some(0) => Ok(Some(false)),
            Some(1) => Ok(Some(true)),
            _ => Err("invalid VMess boolean field"),
        },
        _ => Err("invalid VMess boolean field"),
    }
}
