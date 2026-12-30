//! V2Fly v5 `streamSettings`, TLS/uTLS, `socketSettings`, and `mux` codecs.

use serde_json::{Map, Value};

use crate::formats::v2fly::common;
use crate::ir::{
    ClientTlsIdentity, DialOptions, GrpcTransport, Http1Transport, HttpUpgradeTransport,
    MkcpTransport, MultiplexOptions, TlsOptions, Transport, WsTransport,
};
use crate::wire::helpers::{self, FieldError};

/// Parsed V2Fly v5 `streamSettings` decoupled from the protocol payload.
#[derive(Debug, Default)]
pub(super) struct ParsedStream {
    pub(super) transport: Option<Transport>,
    pub(super) tls: Option<TlsOptions>,
    pub(super) is_hysteria2: bool,
    pub(super) hysteria2_password: Option<String>,
    pub(super) explicit_no_security: bool,
}

pub(super) fn parse_stream_settings(
    map: &Map<String, Value>,
    tag: &str,
    dial: &mut DialOptions,
    warnings: &mut Vec<String>,
) -> Result<ParsedStream, FieldError> {
    let mut out = ParsedStream::default();

    if let Some(strategy) =
        common::optional_non_empty_str(map, "domainStrategy", "streamSettings.domainStrategy")?
    {
        dial.ip_version = common::parse_ip_strategy(strategy)?;
    }

    if let Some(sock) =
        helpers::optional_object(map, "socketSettings", "streamSettings.socketSettings")?
    {
        parse_socket_settings(sock, dial)?;
    }

    let transport = common::optional_non_empty_str(map, "transport", "streamSettings.transport")?;
    let ts =
        helpers::optional_object(map, "transportSettings", "streamSettings.transportSettings")?;

    match transport {
        None | Some("tcp") => {
            if let Some(obj) = ts {
                out.transport = parse_raw_http(obj)?;
            }
        }
        Some("ws") => {
            out.transport = Some(Transport::Ws(parse_ws(ts)?));
        }
        Some("grpc") => {
            out.transport = Some(Transport::Grpc(parse_grpc(ts)?));
        }
        Some("kcp") => {
            out.transport = Some(Transport::Mkcp(parse_mkcp(ts)?));
        }
        Some("httpupgrade") => {
            out.transport = Some(Transport::HttpUpgrade(parse_httpupgrade(ts)?));
        }
        Some("hysteria2") => {
            out.is_hysteria2 = true;
            if let Some(obj) = ts {
                out.hysteria2_password = common::optional_non_empty_str(
                    obj,
                    "password",
                    "streamSettings.transportSettings.password",
                )?
                .map(str::to_owned);
            }
        }
        Some(other) => {
            return Err(FieldError::field(
                "streamSettings.transport",
                format!("unsupported V2Fly v5 transport \"{other}\""),
            ));
        }
    }

    out.explicit_no_security =
        common::optional_non_empty_str(map, "security", "streamSettings.security")? == Some("none");
    out.tls = parse_security(map, tag, warnings)?;
    Ok(out)
}

fn parse_socket_settings(
    sock: &Map<String, Value>,
    dial: &mut DialOptions,
) -> Result<(), FieldError> {
    if let Some(iface) = common::optional_non_empty_str(
        sock,
        "bindToDevice",
        "streamSettings.socketSettings.bindToDevice",
    )? {
        dial.bind_interface = Some(iface.to_owned());
    }
    if let Some(mark) = helpers::optional_u32(sock, "mark", "streamSettings.socketSettings.mark")? {
        dial.routing_mark = Some(mark);
    }
    let tfo = helpers::optional_bool(
        sock,
        "tcpFastOpen",
        "streamSettings.socketSettings.tcpFastOpen",
    )?
    .or(helpers::optional_bool(
        sock,
        "tfo",
        "streamSettings.socketSettings.tfo",
    )?);
    if let Some(enabled) = tfo {
        dial.tcp_fast_open = Some(enabled);
    }
    if let Some(mptcp) =
        helpers::optional_bool(sock, "mptcp", "streamSettings.socketSettings.mptcp")?
    {
        dial.tcp_multi_path = Some(mptcp);
    }
    if let Some(strategy) = common::optional_non_empty_str(
        sock,
        "domainStrategy",
        "streamSettings.socketSettings.domainStrategy",
    )? {
        dial.ip_version = common::parse_ip_strategy(strategy)?;
    }
    Ok(())
}

fn parse_raw_http(ts: &Map<String, Value>) -> Result<Option<Transport>, FieldError> {
    let header =
        helpers::optional_object(ts, "headerSettings", "transportSettings.headerSettings")?.or(
            helpers::optional_object(ts, "header", "transportSettings.header")?,
        );
    let Some(header) = header else {
        return Ok(None);
    };
    if helpers::optional_str(header, "type", "transportSettings.headerSettings.type")?
        != Some("http")
    {
        return Ok(None);
    }
    let Some(req) = helpers::optional_object(
        header,
        "request",
        "transportSettings.headerSettings.request",
    )?
    else {
        return Ok(Some(Transport::RawHttp(Http1Transport::default())));
    };
    let method = common::optional_non_empty_str(
        req,
        "method",
        "transportSettings.headerSettings.request.method",
    )?
    .map(str::to_owned);
    let paths =
        common::parse_string_or_vec(req, "path", "transportSettings.headerSettings.request.path")?;
    let headers = common::parse_string_or_vec_header_map(
        req,
        "headers",
        "transportSettings.headerSettings.request.headers",
    )?;
    Ok(Some(Transport::RawHttp(Http1Transport {
        method,
        paths,
        headers,
    })))
}

fn parse_ws(ts: Option<&Map<String, Value>>) -> Result<WsTransport, FieldError> {
    let Some(obj) = ts else {
        return Ok(WsTransport::default());
    };
    let path =
        common::optional_non_empty_str(obj, "path", "transportSettings.path")?.map(str::to_owned);
    let mut headers = common::parse_header_list(obj, "header", "transportSettings.header")?;
    if let Some(host) = common::optional_non_empty_str(obj, "host", "transportSettings.host")?
        && !common::has_header_case_insensitive(&headers, "host")
    {
        headers.insert("Host".to_owned(), host.to_owned());
    }
    Ok(WsTransport {
        path,
        headers,
        max_early_data: helpers::optional_u32(
            obj,
            "maxEarlyData",
            "transportSettings.maxEarlyData",
        )?,
        early_data_header_name: common::optional_non_empty_str(
            obj,
            "earlyDataHeaderName",
            "transportSettings.earlyDataHeaderName",
        )?
        .map(str::to_owned),
    })
}

fn parse_grpc(ts: Option<&Map<String, Value>>) -> Result<GrpcTransport, FieldError> {
    let Some(obj) = ts else {
        return Ok(GrpcTransport::default());
    };
    Ok(GrpcTransport {
        service_name: common::optional_non_empty_str(
            obj,
            "serviceName",
            "transportSettings.serviceName",
        )?
        .map(str::to_owned),
        authority: None,
        multi_mode: helpers::optional_bool(obj, "multiMode", "transportSettings.multiMode")?,
    })
}

fn parse_httpupgrade(ts: Option<&Map<String, Value>>) -> Result<HttpUpgradeTransport, FieldError> {
    let Some(obj) = ts else {
        return Ok(HttpUpgradeTransport::default());
    };
    let path =
        common::optional_non_empty_str(obj, "path", "transportSettings.path")?.map(str::to_owned);
    let mut headers = common::parse_header_list(obj, "header", "transportSettings.header")?;
    if let Some(host) = common::optional_non_empty_str(obj, "host", "transportSettings.host")?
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

fn parse_mkcp(ts: Option<&Map<String, Value>>) -> Result<MkcpTransport, FieldError> {
    let Some(obj) = ts else {
        return Ok(MkcpTransport::default());
    };
    let header = helpers::optional_object(obj, "headerConfig", "transportSettings.headerConfig")?
        .or(helpers::optional_object(
            obj,
            "header",
            "transportSettings.header",
        )?)
        .and_then(|h| h.get("type"))
        .and_then(Value::as_str)
        .and_then(common::parse_mkcp_header);
    Ok(MkcpTransport {
        mtu: helpers::optional_u32(obj, "mtu", "transportSettings.mtu")?,
        tti: helpers::optional_u32(obj, "tti", "transportSettings.tti")?,
        uplink_capacity: helpers::optional_u32(
            obj,
            "uplinkCapacity",
            "transportSettings.uplinkCapacity",
        )?,
        downlink_capacity: helpers::optional_u32(
            obj,
            "downlinkCapacity",
            "transportSettings.downlinkCapacity",
        )?,
        congestion: helpers::optional_bool(obj, "congestion", "transportSettings.congestion")?,
        read_buffer: helpers::optional_u32(
            obj,
            "readBufferSize",
            "transportSettings.readBufferSize",
        )?,
        write_buffer: helpers::optional_u32(
            obj,
            "writeBufferSize",
            "transportSettings.writeBufferSize",
        )?,
        seed: common::optional_non_empty_str(obj, "seed", "transportSettings.seed")?
            .map(str::to_owned),
        header,
    })
}

fn parse_security(
    map: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<TlsOptions>, FieldError> {
    let security = common::optional_non_empty_str(map, "security", "streamSettings.security")?;
    let sec_obj =
        helpers::optional_object(map, "securitySettings", "streamSettings.securitySettings")?;
    match security {
        None | Some("none") => Ok(None),
        Some("tls") => Ok(Some(parse_tls_config(sec_obj, tag, warnings)?)),
        Some("utls") => {
            let obj = sec_obj.ok_or_else(|| {
                FieldError::field(
                    "streamSettings.securitySettings",
                    "missing securitySettings for security \"utls\"",
                )
            })?;
            let tls_cfg = helpers::optional_object(obj, "tlsConfig", "securitySettings.tlsConfig")?;
            let mut tls = parse_tls_config(tls_cfg, tag, warnings)?;
            let imitate =
                common::optional_non_empty_str(obj, "imitate", "securitySettings.imitate")?
                    .map(common::parse_utls_imitate)
                    .transpose()?;
            tls.utls_fingerprint = imitate.map(str::to_owned);
            Ok(Some(tls))
        }
        Some(other) => Err(FieldError::field(
            "streamSettings.security",
            format!("unsupported V2Fly v5 security \"{other}\""),
        )),
    }
}

fn parse_tls_config(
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
    if let Some(arr) = helpers::optional_string_array(
        obj,
        "pinnedPeerCertificateChainSha256",
        "securitySettings.pinnedPeerCertificateChainSha256",
    )? {
        for raw in arr {
            if let Some(digest) = crate::ir::parse_sha256_base64(&raw) {
                if !pinned.contains(&digest) {
                    pinned.push(digest);
                }
            } else {
                warnings.push(format!(
                    "v2fly outbound \"{tag}\": ignoring invalid Base64 SHA-256 pin in pinnedPeerCertificateChainSha256"
                ));
            }
        }
    }

    let allow_insecure_pinned = helpers::optional_bool(
        obj,
        "allowInsecureIfPinnedPeerCertificate",
        "securitySettings.allowInsecureIfPinnedPeerCertificate",
    )?
    .unwrap_or(false);
    let allow_insecure =
        helpers::optional_bool(obj, "allowInsecure", "securitySettings.allowInsecure")?
            .unwrap_or(false);

    let mut ca_certificate_pem = Vec::new();
    let mut client_identity = None;
    if let Some(certs_val) = obj.get("certificate").filter(|v| !v.is_null()) {
        let certs = certs_val
            .as_array()
            .ok_or_else(|| FieldError::field("securitySettings.certificate", "expected array"))?;
        for (idx, item) in certs.iter().enumerate() {
            let cert_obj = item.as_object().ok_or_else(|| {
                FieldError::field(
                    &format!("securitySettings.certificate.{idx}"),
                    "expected object",
                )
            })?;
            let cert_lines = helpers::optional_string_array(
                cert_obj,
                "certificate",
                &format!("securitySettings.certificate.{idx}.certificate"),
            )?
            .unwrap_or_default();
            let key_lines = helpers::optional_string_array(
                cert_obj,
                "key",
                &format!("securitySettings.certificate.{idx}.key"),
            )?
            .unwrap_or_default();
            let usage = helpers::optional_str(
                cert_obj,
                "usage",
                &format!("securitySettings.certificate.{idx}.usage"),
            )?;
            if !cert_lines.is_empty() && !key_lines.is_empty() && client_identity.is_none() {
                client_identity = Some(ClientTlsIdentity {
                    certificate_pem: cert_lines,
                    private_key_pem: key_lines,
                });
            } else if !cert_lines.is_empty()
                && key_lines.is_empty()
                && matches!(usage, None | Some("AUTHORITY_VERIFY"))
            {
                ca_certificate_pem.extend(cert_lines);
            }
        }
    }

    Ok(TlsOptions {
        enabled: true,
        server_name: common::optional_non_empty_str(
            obj,
            "serverName",
            "securitySettings.serverName",
        )?
        .map(str::to_owned),
        insecure: allow_insecure || (allow_insecure_pinned && !pinned.is_empty()),
        alpn: helpers::optional_string_array(obj, "nextProtocol", "securitySettings.nextProtocol")?
            .unwrap_or_default(),
        pinned_cert_sha256: pinned,
        client_identity,
        ca_certificate_pem,
        utls_fingerprint: None,
        reality: None,
        ech: None,
    })
}

pub(super) fn parse_mux(map: &Map<String, Value>) -> Result<Option<MultiplexOptions>, FieldError> {
    let enabled = helpers::optional_bool(map, "enabled", "mux.enabled")?.unwrap_or(false);
    if !enabled {
        return Ok(None);
    }
    Ok(Some(MultiplexOptions {
        concurrency: helpers::optional_i32(map, "concurrency", "mux.concurrency")?,
        ..MultiplexOptions::default()
    }))
}

pub(super) fn emit_mux(mux: &MultiplexOptions, tag: &str, warnings: &mut Vec<String>) -> Value {
    if mux.xudp_concurrency.is_some()
        || mux.xudp_proxy_udp443.is_some()
        || mux.protocol.is_some()
        || mux.padding.is_some()
        || mux.brutal.is_some()
        || mux.max_connections.is_some()
        || mux.min_streams.is_some()
        || mux.max_streams.is_some()
    {
        warnings.push(format!(
            "v2fly outbound \"{tag}\": omitting unsupported multiplex fields"
        ));
    }
    let mut out = Map::new();
    out.insert("enabled".to_owned(), Value::Bool(true));
    common::insert_i32(&mut out, "concurrency", mux.concurrency);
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

    let sock = emit_socket_settings(dial);
    let has_sock = sock.is_some();
    if let Some(opt) = sock {
        stream.insert("socketSettings".to_owned(), Value::Object(opt));
    }

    if !has_transport && !has_tls && !has_sock {
        return None;
    }
    if !has_transport {
        stream.insert("transport".to_owned(), Value::String("tcp".to_owned()));
    }
    Some(stream)
}

pub(super) fn emit_socket_settings(dial: &DialOptions) -> Option<Map<String, Value>> {
    let mut opt = Map::new();
    common::insert_str(&mut opt, "bindToDevice", dial.bind_interface.as_deref());
    common::insert_u32(&mut opt, "mark", dial.routing_mark);
    common::insert_bool(&mut opt, "tcpFastOpen", dial.tcp_fast_open);
    common::insert_bool(&mut opt, "mptcp", dial.tcp_multi_path);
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
        Transport::Ws(ws) => {
            stream.insert("transport".to_owned(), Value::String("ws".to_owned()));
            let mut ts = Map::new();
            common::insert_str(&mut ts, "path", ws.path.as_deref());
            if !ws.headers.is_empty() {
                ts.insert("header".to_owned(), common::emit_header_list(&ws.headers));
            }
            common::insert_u32(&mut ts, "maxEarlyData", ws.max_early_data);
            common::insert_str(
                &mut ts,
                "earlyDataHeaderName",
                ws.early_data_header_name.as_deref(),
            );
            if !ts.is_empty() {
                stream.insert("transportSettings".to_owned(), Value::Object(ts));
            }
        }
        Transport::HttpUpgrade(hu) => {
            if hu.fast_open.is_some() {
                warnings.push(format!(
                    "v2fly outbound \"{tag}\": omitting unsupported httpupgrade fast_open flag"
                ));
            }
            stream.insert(
                "transport".to_owned(),
                Value::String("httpupgrade".to_owned()),
            );
            let mut ts = Map::new();
            common::insert_str(&mut ts, "path", hu.path.as_deref());
            if !hu.headers.is_empty() {
                ts.insert("header".to_owned(), common::emit_header_list(&hu.headers));
            }
            if !ts.is_empty() {
                stream.insert("transportSettings".to_owned(), Value::Object(ts));
            }
        }
        Transport::Grpc(grpc) => {
            if grpc.authority.is_some() {
                warnings.push(format!(
                    "v2fly outbound \"{tag}\": omitting unsupported gRPC authority field"
                ));
            }
            stream.insert("transport".to_owned(), Value::String("grpc".to_owned()));
            let mut ts = Map::new();
            common::insert_str(&mut ts, "serviceName", grpc.service_name.as_deref());
            common::insert_bool(&mut ts, "multiMode", grpc.multi_mode);
            if !ts.is_empty() {
                stream.insert("transportSettings".to_owned(), Value::Object(ts));
            }
        }
        Transport::Mkcp(kcp) => emit_mkcp(kcp, stream),
        Transport::Xhttp(_) => {
            warnings.push(format!(
                "skipping outbound \"{tag}\": XHTTP transport is unsupported in V2Fly v5"
            ));
            return None;
        }
        Transport::H2(_) => {
            warnings.push(format!(
                "skipping outbound \"{tag}\": HTTP/2 transport is unsupported in V2Fly v5 emitter"
            ));
            return None;
        }
    }
    Some(())
}

fn emit_raw_http(http: &Http1Transport, stream: &mut Map<String, Value>) {
    stream.insert("transport".to_owned(), Value::String("tcp".to_owned()));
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
    let mut ts = Map::new();
    ts.insert("headerSettings".to_owned(), Value::Object(header));
    stream.insert("transportSettings".to_owned(), Value::Object(ts));
}

fn emit_mkcp(kcp: &MkcpTransport, stream: &mut Map<String, Value>) {
    stream.insert("transport".to_owned(), Value::String("kcp".to_owned()));
    let mut ts = Map::new();
    common::insert_u32(&mut ts, "mtu", kcp.mtu);
    common::insert_u32(&mut ts, "tti", kcp.tti);
    common::insert_u32(&mut ts, "uplinkCapacity", kcp.uplink_capacity);
    common::insert_u32(&mut ts, "downlinkCapacity", kcp.downlink_capacity);
    common::insert_bool(&mut ts, "congestion", kcp.congestion);
    common::insert_u32(&mut ts, "readBufferSize", kcp.read_buffer);
    common::insert_u32(&mut ts, "writeBufferSize", kcp.write_buffer);
    common::insert_str(&mut ts, "seed", kcp.seed.as_deref());
    if let Some(header) = kcp.header {
        let mut h = Map::new();
        h.insert(
            "type".to_owned(),
            Value::String(header.as_clash_str().to_owned()),
        );
        ts.insert("headerConfig".to_owned(), Value::Object(h));
    }
    if !ts.is_empty() {
        stream.insert("transportSettings".to_owned(), Value::Object(ts));
    }
}

pub(super) fn emit_security(
    tls: &TlsOptions,
    stream: &mut Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<()> {
    if tls.reality.is_some() {
        warnings.push(format!(
            "skipping outbound \"{tag}\": REALITY security is unsupported in V2Fly v5"
        ));
        return None;
    }
    if tls.ech.is_some() {
        warnings.push(format!(
            "skipping outbound \"{tag}\": ECH is unsupported in V2Fly v5"
        ));
        return None;
    }

    let mut tls_cfg = Map::new();
    common::insert_str(&mut tls_cfg, "serverName", tls.server_name.as_deref());
    common::insert_string_vec(&mut tls_cfg, "nextProtocol", &tls.alpn);
    if !tls.pinned_cert_sha256.is_empty() {
        let hashes = tls
            .pinned_cert_sha256
            .iter()
            .map(|d| Value::String(crate::ir::format_sha256_base64(d)))
            .collect();
        tls_cfg.insert(
            "pinnedPeerCertificateChainSha256".to_owned(),
            Value::Array(hashes),
        );
    }
    if tls.insecure {
        if tls.pinned_cert_sha256.is_empty() {
            warnings.push(format!(
                "v2fly outbound \"{tag}\": emitting unpinned allowInsecure, which newer V2Fly v5 builds restrict"
            ));
            tls_cfg.insert("allowInsecure".to_owned(), Value::Bool(true));
        } else {
            tls_cfg.insert(
                "allowInsecureIfPinnedPeerCertificate".to_owned(),
                Value::Bool(true),
            );
        }
    }
    let mut certs = Vec::new();
    if !tls.ca_certificate_pem.is_empty() {
        let mut entry = Map::new();
        entry.insert(
            "usage".to_owned(),
            Value::String("AUTHORITY_VERIFY".to_owned()),
        );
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
        tls_cfg.insert("certificate".to_owned(), Value::Array(certs));
    }

    if let Some(fp) = tls.utls_fingerprint.as_deref() {
        let Some(imitate) = common::emit_utls_imitate(fp) else {
            warnings.push(format!(
                "skipping outbound \"{tag}\": unsupported V2Fly uTLS fingerprint \"{fp}\""
            ));
            return None;
        };
        stream.insert("security".to_owned(), Value::String("utls".to_owned()));
        let mut utls = Map::new();
        utls.insert("imitate".to_owned(), Value::String(imitate.to_owned()));
        if !tls_cfg.is_empty() {
            utls.insert("tlsConfig".to_owned(), Value::Object(tls_cfg));
        }
        stream.insert("securitySettings".to_owned(), Value::Object(utls));
    } else {
        stream.insert("security".to_owned(), Value::String("tls".to_owned()));
        if !tls_cfg.is_empty() {
            stream.insert("securitySettings".to_owned(), Value::Object(tls_cfg));
        }
    }
    Some(())
}
