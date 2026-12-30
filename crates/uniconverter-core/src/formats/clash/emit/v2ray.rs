//! Clash emitters for V2Ray transports, `vmess` (incl. `mkcp-opts`), and `vless` (incl. `xhttp-opts`).

use serde_json::{Map, Number, Value};

use super::super::common;
use crate::ir::{
    IrNode, MkcpTransport, Transport, VlessProxy, VmessProxy, XhttpDownloadSettings, XhttpMode,
    XhttpReuseSettings, XhttpTransport,
};

pub(super) fn emit_base_transport(
    out: &mut Map<String, Value>,
    transport: &Transport,
    tag: &str,
    warnings: &mut Vec<String>,
) {
    match transport {
        Transport::RawHttp(http) => {
            out.insert("network".to_owned(), Value::String("http".to_owned()));
            let mut opts = Map::new();
            common::insert_opt_str(&mut opts, "method", http.method.as_deref());
            common::insert_string_list(&mut opts, "path", &http.paths);
            common::insert_string_vec_map(&mut opts, "headers", &http.headers);
            if !opts.is_empty() {
                out.insert("http-opts".to_owned(), Value::Object(opts));
            }
        }
        Transport::H2(h2) => {
            out.insert("network".to_owned(), Value::String("h2".to_owned()));
            let mut opts = Map::new();
            common::insert_string_list(&mut opts, "host", &h2.hosts);
            common::insert_opt_str(&mut opts, "path", h2.path.as_deref());
            if !opts.is_empty() {
                out.insert("h2-opts".to_owned(), Value::Object(opts));
            }
        }
        Transport::Ws(ws) => {
            out.insert("network".to_owned(), Value::String("ws".to_owned()));
            let mut opts = Map::new();
            common::insert_opt_str(&mut opts, "path", ws.path.as_deref());
            common::insert_string_map(&mut opts, "headers", &ws.headers);
            common::insert_opt_u32(&mut opts, "max-early-data", ws.max_early_data);
            common::insert_opt_str(
                &mut opts,
                "early-data-header-name",
                ws.early_data_header_name.as_deref(),
            );
            if !opts.is_empty() {
                out.insert("ws-opts".to_owned(), Value::Object(opts));
            }
        }
        Transport::HttpUpgrade(upgrade) => {
            out.insert("network".to_owned(), Value::String("ws".to_owned()));
            let mut opts = Map::new();
            common::insert_opt_str(&mut opts, "path", upgrade.path.as_deref());
            common::insert_string_map(&mut opts, "headers", &upgrade.headers);
            opts.insert("v2ray-http-upgrade".to_owned(), Value::Bool(true));
            common::insert_opt_bool(&mut opts, "v2ray-http-upgrade-fast-open", upgrade.fast_open);
            out.insert("ws-opts".to_owned(), Value::Object(opts));
        }
        Transport::Grpc(grpc) => {
            out.insert("network".to_owned(), Value::String("grpc".to_owned()));
            let mut opts = Map::new();
            common::insert_opt_str(&mut opts, "grpc-service-name", grpc.service_name.as_deref());
            if grpc.authority.is_some() || grpc.multi_mode.is_some() {
                warnings.push(format!(
                    "proxy \"{tag}\": dropped gRPC authority/multi-mode fields unsupported by Clash"
                ));
            }
            if !opts.is_empty() {
                out.insert("grpc-opts".to_owned(), Value::Object(opts));
            }
        }
        Transport::Xhttp(_) | Transport::Mkcp(_) => {
            warnings.push(format!(
                "proxy \"{tag}\": dropped unsupported transport on this protocol"
            ));
        }
    }
}

fn emit_mkcp(out: &mut Map<String, Value>, mkcp: &MkcpTransport) {
    out.insert("network".to_owned(), Value::String("kcp".to_owned()));
    let mut opts = Map::new();
    common::insert_opt_u32(&mut opts, "mtu", mkcp.mtu);
    common::insert_opt_u32(&mut opts, "tti", mkcp.tti);
    common::insert_opt_u32(&mut opts, "uplink-capacity", mkcp.uplink_capacity);
    common::insert_opt_u32(&mut opts, "downlink-capacity", mkcp.downlink_capacity);
    common::insert_opt_bool(&mut opts, "congestion", mkcp.congestion);
    common::insert_opt_u32(&mut opts, "read-buffer", mkcp.read_buffer);
    common::insert_opt_u32(&mut opts, "write-buffer", mkcp.write_buffer);
    common::insert_opt_str(&mut opts, "seed", mkcp.seed.as_deref());
    if let Some(header) = mkcp.header {
        opts.insert(
            "header".to_owned(),
            Value::String(header.as_clash_str().to_owned()),
        );
    }
    if !opts.is_empty() {
        out.insert("mkcp-opts".to_owned(), Value::Object(opts));
    }
}

fn emit_reuse_settings(reuse: &XhttpReuseSettings) -> Map<String, Value> {
    let mut obj = Map::new();
    if let Some(val) = &reuse.max_concurrency {
        obj.insert(
            "max-concurrency".to_owned(),
            common::range_or_int_to_value(val),
        );
    }
    if let Some(val) = &reuse.max_connections {
        obj.insert(
            "max-connections".to_owned(),
            common::range_or_int_to_value(val),
        );
    }
    if let Some(val) = &reuse.c_max_reuse_times {
        obj.insert(
            "c-max-reuse-times".to_owned(),
            common::range_or_int_to_value(val),
        );
    }
    if let Some(val) = &reuse.h_max_request_times {
        obj.insert(
            "h-max-request-times".to_owned(),
            common::range_or_int_to_value(val),
        );
    }
    if let Some(val) = &reuse.h_max_reusable_secs {
        obj.insert(
            "h-max-reusable-secs".to_owned(),
            common::range_or_int_to_value(val),
        );
    }
    common::insert_opt_i64(&mut obj, "h-keep-alive-period", reuse.h_keep_alive_period);
    obj
}

fn emit_download_settings(
    download: &XhttpDownloadSettings,
    outer_tls_enabled: bool,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Map<String, Value> {
    let mut obj = Map::new();
    common::insert_opt_str(&mut obj, "server", download.server.as_deref());
    common::insert_opt_u16(&mut obj, "port", download.port);
    common::insert_opt_str(&mut obj, "host", download.host.as_deref());
    common::insert_opt_str(&mut obj, "path", download.path.as_deref());
    common::insert_string_map(&mut obj, "headers", &download.headers);
    if let Some(reuse) = &download.reuse_settings {
        let reuse_obj = emit_reuse_settings(reuse);
        if !reuse_obj.is_empty() {
            obj.insert("reuse-settings".to_owned(), Value::Object(reuse_obj));
        }
    }
    match &download.tls {
        Some(dl_tls) if dl_tls.enabled => {
            common::emit_tls_fields(&mut obj, dl_tls, true, true, tag, warnings);
        }
        _ if outer_tls_enabled => {
            obj.insert("tls".to_owned(), Value::Bool(false));
        }
        _ => {}
    }
    obj
}

fn emit_xhttp(
    out: &mut Map<String, Value>,
    xhttp: &XhttpTransport,
    outer_tls_enabled: bool,
    tag: &str,
    warnings: &mut Vec<String>,
) {
    out.insert("network".to_owned(), Value::String("xhttp".to_owned()));
    let mut opts = Map::new();
    common::insert_opt_str(&mut opts, "mode", xhttp.mode.map(XhttpMode::as_str));
    common::insert_opt_str(&mut opts, "path", xhttp.path.as_deref());
    common::insert_opt_str(&mut opts, "host", xhttp.host.as_deref());
    common::insert_string_map(&mut opts, "headers", &xhttp.headers);
    common::insert_opt_bool(&mut opts, "no-grpc-header", xhttp.no_grpc_header);
    if let Some(val) = &xhttp.x_padding_bytes {
        opts.insert(
            "x-padding-bytes".to_owned(),
            common::range_or_int_to_value(val),
        );
    }
    common::insert_opt_bool(&mut opts, "x-padding-obfs-mode", xhttp.x_padding_obfs_mode);
    common::insert_opt_str(&mut opts, "x-padding-key", xhttp.x_padding_key.as_deref());
    common::insert_opt_str(
        &mut opts,
        "x-padding-header",
        xhttp.x_padding_header.as_deref(),
    );
    common::insert_opt_str(
        &mut opts,
        "x-padding-placement",
        xhttp.x_padding_placement.as_deref(),
    );
    common::insert_opt_str(
        &mut opts,
        "x-padding-method",
        xhttp.x_padding_method.as_deref(),
    );
    common::insert_opt_str(
        &mut opts,
        "uplink-http-method",
        xhttp.uplink_http_method.as_deref(),
    );
    common::insert_opt_str(
        &mut opts,
        "session-placement",
        xhttp.session_placement.as_deref(),
    );
    common::insert_opt_str(&mut opts, "session-key", xhttp.session_key.as_deref());
    common::insert_opt_str(&mut opts, "seq-placement", xhttp.seq_placement.as_deref());
    common::insert_opt_str(&mut opts, "seq-key", xhttp.seq_key.as_deref());
    common::insert_opt_str(
        &mut opts,
        "uplink-data-placement",
        xhttp.uplink_data_placement.as_deref(),
    );
    common::insert_opt_str(
        &mut opts,
        "uplink-data-key",
        xhttp.uplink_data_key.as_deref(),
    );
    common::insert_opt_u64(&mut opts, "uplink-chunk-size", xhttp.uplink_chunk_size);
    if let Some(val) = &xhttp.sc_max_each_post_bytes {
        opts.insert(
            "sc-max-each-post-bytes".to_owned(),
            common::range_or_int_to_value(val),
        );
    }
    if let Some(val) = &xhttp.sc_min_posts_interval_ms {
        opts.insert(
            "sc-min-posts-interval-ms".to_owned(),
            common::range_or_int_to_value(val),
        );
    }
    if let Some(reuse) = &xhttp.reuse_settings {
        let reuse_obj = emit_reuse_settings(reuse);
        if !reuse_obj.is_empty() {
            opts.insert("reuse-settings".to_owned(), Value::Object(reuse_obj));
        }
    }
    if let Some(download) = &xhttp.download_settings {
        let dl_obj = emit_download_settings(download, outer_tls_enabled, tag, warnings);
        if !dl_obj.is_empty() {
            opts.insert("download-settings".to_owned(), Value::Object(dl_obj));
        }
    }
    if !opts.is_empty() {
        out.insert("xhttp-opts".to_owned(), Value::Object(opts));
    }
}

pub(super) fn emit_vmess(
    node: &IrNode,
    proxy: &VmessProxy,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    if matches!(proxy.transport, Some(Transport::Xhttp(_))) {
        warnings.push(format!(
            "proxy \"{}\": skipped VMess node with unsupported XHTTP transport",
            node.tag
        ));
        return None;
    }

    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(node.tag.clone()));
    out.insert("type".to_owned(), Value::String("vmess".to_owned()));
    out.insert("server".to_owned(), Value::String(proxy.server.clone()));
    out.insert("port".to_owned(), Value::Number(Number::from(proxy.port)));
    out.insert("uuid".to_owned(), Value::String(proxy.uuid.clone()));
    out.insert(
        "alterId".to_owned(),
        Value::Number(Number::from(proxy.alter_id)),
    );
    out.insert("cipher".to_owned(), Value::String(proxy.cipher.clone()));
    common::insert_opt_bool(&mut out, "global-padding", proxy.global_padding);
    common::insert_opt_bool(&mut out, "authenticated-length", proxy.authenticated_length);
    common::insert_opt_str(
        &mut out,
        "packet-encoding",
        proxy.packet_encoding.as_deref(),
    );

    if let Some(transport) = &proxy.transport {
        match transport {
            Transport::Mkcp(mkcp) => emit_mkcp(&mut out, mkcp),
            other => emit_base_transport(&mut out, other, &node.tag, warnings),
        }
    }
    if let Some(mux) = &proxy.multiplex {
        common::emit_multiplex(&mut out, mux, &node.tag, warnings);
    }
    if let Some(tls_opts) = &proxy.tls {
        common::emit_tls_fields(&mut out, tls_opts, true, true, &node.tag, warnings);
    }
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Some(Value::Object(out))
}

pub(super) fn emit_vless(
    node: &IrNode,
    proxy: &VlessProxy,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    if matches!(proxy.transport, Some(Transport::Mkcp(_))) {
        warnings.push(format!(
            "proxy \"{}\": skipped VLESS node with unsupported mKCP transport",
            node.tag
        ));
        return None;
    }

    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(node.tag.clone()));
    out.insert("type".to_owned(), Value::String("vless".to_owned()));
    out.insert("server".to_owned(), Value::String(proxy.server.clone()));
    out.insert("port".to_owned(), Value::Number(Number::from(proxy.port)));
    out.insert("uuid".to_owned(), Value::String(proxy.uuid.clone()));
    common::insert_opt_str(&mut out, "flow", proxy.flow.as_deref());
    common::insert_opt_str(&mut out, "encryption", proxy.encryption.as_deref());
    common::insert_opt_str(
        &mut out,
        "packet-encoding",
        proxy.packet_encoding.as_deref(),
    );
    common::insert_opt_str(&mut out, "client-version", proxy.client_version.as_deref());

    let outer_tls_enabled = proxy.tls.as_ref().is_some_and(|tls_opts| tls_opts.enabled);
    if let Some(transport) = &proxy.transport {
        match transport {
            Transport::Xhttp(xhttp) => {
                emit_xhttp(&mut out, xhttp, outer_tls_enabled, &node.tag, warnings);
            }
            other => emit_base_transport(&mut out, other, &node.tag, warnings),
        }
    }
    if let Some(mux) = &proxy.multiplex {
        common::emit_multiplex(&mut out, mux, &node.tag, warnings);
    }
    if let Some(tls_opts) = &proxy.tls {
        common::emit_tls_fields(&mut out, tls_opts, true, true, &node.tag, warnings);
    }
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Some(Value::Object(out))
}
