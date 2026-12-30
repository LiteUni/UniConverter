//! Clash emitters for standalone Shadowsocks and folded Shadowsocks+ShadowTLS chains.

use serde_json::{Map, Number, Value};

use super::super::common;
use crate::ir::{DialOptions, IrNode, IrProtocol, ShadowsocksProxy, Sip003Plugin};

fn emit_sip003_plugin(
    out: &mut Map<String, Value>,
    plugin: &Sip003Plugin,
    tag: &str,
    warnings: &mut Vec<String>,
) -> bool {
    let clash_plugin = match plugin.name.as_str() {
        "obfs" | "obfs-local" => "obfs",
        "v2ray-plugin" => "v2ray-plugin",
        other => {
            warnings.push(format!(
                "proxy \"{tag}\": skipped Shadowsocks plugin \"{other}\" (unsupported by Clash)"
            ));
            return false;
        }
    };
    out.insert("plugin".to_owned(), Value::String(clash_plugin.to_owned()));

    let mut opts = Map::new();
    common::insert_opt_str(&mut opts, "mode", plugin.mode.as_deref());
    common::insert_opt_str(&mut opts, "host", plugin.host.as_deref());
    if clash_plugin == "v2ray-plugin" {
        common::insert_opt_bool(&mut opts, "tls", plugin.tls);
        common::insert_opt_str(&mut opts, "path", plugin.path.as_deref());
        common::insert_opt_bool(&mut opts, "mux", plugin.mux);
    }
    if !plugin.extra.is_empty() {
        warnings.push(format!(
            "proxy \"{tag}\": dropped {} extra SIP003 plugin option(s) unsupported by Clash",
            plugin.extra.len()
        ));
    }
    if !opts.is_empty() {
        out.insert("plugin-opts".to_owned(), Value::Object(opts));
    }
    true
}

pub(super) fn emit_standalone(
    node: &IrNode,
    proxy: &ShadowsocksProxy,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    let (Some(server), Some(port)) = (proxy.server.as_deref(), proxy.port) else {
        warnings.push(format!(
            "proxy \"{}\": skipped Shadowsocks node missing server/port (no foldable ShadowTLS detour)",
            node.tag
        ));
        return None;
    };

    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(node.tag.clone()));
    out.insert("type".to_owned(), Value::String("ss".to_owned()));
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    out.insert("port".to_owned(), Value::Number(Number::from(port)));
    out.insert("cipher".to_owned(), Value::String(proxy.cipher.clone()));
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));

    if let Some(plugin) = &proxy.plugin
        && !emit_sip003_plugin(&mut out, plugin, &node.tag, warnings)
    {
        return None;
    }
    common::emit_udp_over_tcp(&mut out, proxy.udp_over_tcp);
    if let Some(mux) = &proxy.multiplex {
        common::emit_multiplex(&mut out, mux, &node.tag, warnings);
    }
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Some(Value::Object(out))
}

pub(super) fn emit_folded_shadowtls(
    ss_node: &IrNode,
    stls_node: &IrNode,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    let (IrProtocol::Shadowsocks(ss), IrProtocol::ShadowTls(stls)) =
        (&ss_node.protocol, &stls_node.protocol)
    else {
        return None;
    };

    if ss.plugin.is_some() {
        warnings.push(format!(
            "proxy \"{}\": skipped folded ShadowTLS chain because Shadowsocks already declares a plugin",
            ss_node.tag
        ));
        return None;
    }

    if stls.tls.insecure
        || !stls.tls.alpn.is_empty()
        || !stls.tls.pinned_cert_sha256.is_empty()
        || stls.tls.client_identity.is_some()
        || !stls.tls.ca_certificate_pem.is_empty()
        || stls.tls.reality.is_some()
        || stls.tls.ech.is_some()
    {
        warnings.push(format!(
            "proxy \"{}\": dropped extra ShadowTLS TLS options unsupported by Clash plugin-opts",
            ss_node.tag
        ));
    }

    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(ss_node.tag.clone()));
    out.insert("type".to_owned(), Value::String("ss".to_owned()));
    out.insert("server".to_owned(), Value::String(stls.server.clone()));
    out.insert("port".to_owned(), Value::Number(Number::from(stls.port)));
    out.insert("cipher".to_owned(), Value::String(ss.cipher.clone()));
    out.insert("password".to_owned(), Value::String(ss.password.clone()));
    out.insert("plugin".to_owned(), Value::String("shadow-tls".to_owned()));

    let mut plugin_opts = Map::new();
    common::insert_opt_str(&mut plugin_opts, "host", stls.tls.server_name.as_deref());
    common::insert_opt_str(&mut plugin_opts, "password", stls.password.as_deref());
    plugin_opts.insert(
        "version".to_owned(),
        Value::Number(Number::from(stls.version)),
    );
    out.insert("plugin-opts".to_owned(), Value::Object(plugin_opts));

    common::insert_opt_str(
        &mut out,
        "client-fingerprint",
        stls.tls.utls_fingerprint.as_deref(),
    );
    common::emit_udp_over_tcp(&mut out, ss.udp_over_tcp);
    if let Some(mux) = &ss.multiplex {
        common::emit_multiplex(&mut out, mux, &ss_node.tag, warnings);
    }

    let merged_dial = DialOptions {
        udp_enabled: ss_node.dial.udp_enabled.or(stls_node.dial.udp_enabled),
        ..stls_node.dial.clone()
    };
    common::emit_dial(&mut out, &merged_dial, &ss_node.tag, warnings);
    Some(Value::Object(out))
}
