//! Clash emitters for `direct`, `reject`, `http`, `socks5`, `ssh`, `anytls`, `snell`, `tailscale`, and `openvpn`.

use serde_json::{Map, Number, Value};

use super::super::common;
use crate::ir::{
    self, AnyTlsProxy, HttpProxy, IrNode, OpenVpnControlWrapType, OpenVpnProxy, SnellProxy,
    Socks5Proxy, SshProxy, TailscaleProxy,
};

fn base_map(tag: &str, proxy_type: &str) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(tag.to_owned()));
    out.insert("type".to_owned(), Value::String(proxy_type.to_owned()));
    out
}

fn endpoint_map(tag: &str, proxy_type: &str, server: &str, port: u16) -> Map<String, Value> {
    let mut out = base_map(tag, proxy_type);
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    out.insert("port".to_owned(), Value::Number(Number::from(port)));
    out
}

pub(super) fn emit_direct(node: &IrNode, warnings: &mut Vec<String>) -> Value {
    let mut out = base_map(&node.tag, "direct");
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_reject(node: &IrNode, warnings: &mut Vec<String>) -> Value {
    let mut out = base_map(&node.tag, "reject");
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_http(node: &IrNode, proxy: &HttpProxy, warnings: &mut Vec<String>) -> Value {
    let mut out = endpoint_map(&node.tag, "http", &proxy.server, proxy.port);
    common::insert_opt_str(&mut out, "username", proxy.username.as_deref());
    common::insert_opt_str(&mut out, "password", proxy.password.as_deref());
    if let Some(tls_opts) = &proxy.tls {
        common::emit_tls_fields(&mut out, tls_opts, true, false, &node.tag, warnings);
    }
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_socks5(node: &IrNode, proxy: &Socks5Proxy, warnings: &mut Vec<String>) -> Value {
    let mut out = endpoint_map(&node.tag, "socks5", &proxy.server, proxy.port);
    common::insert_opt_str(&mut out, "username", proxy.username.as_deref());
    common::insert_opt_str(&mut out, "password", proxy.password.as_deref());
    if let Some(tls_opts) = &proxy.tls {
        common::emit_tls_fields(&mut out, tls_opts, true, false, &node.tag, warnings);
    }
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_ssh(node: &IrNode, proxy: &SshProxy, warnings: &mut Vec<String>) -> Value {
    let mut out = endpoint_map(&node.tag, "ssh", &proxy.server, proxy.port);
    out.insert("username".to_owned(), Value::String(proxy.username.clone()));
    common::insert_opt_str(&mut out, "password", proxy.password.as_deref());
    common::insert_opt_str(&mut out, "private-key", proxy.private_key.as_deref());
    common::insert_opt_str(
        &mut out,
        "private-key-passphrase",
        proxy.private_key_passphrase.as_deref(),
    );
    common::insert_string_list(&mut out, "host-key", &proxy.host_key);
    common::insert_string_list(&mut out, "host-key-algorithms", &proxy.host_key_algorithms);
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_anytls(node: &IrNode, proxy: &AnyTlsProxy, warnings: &mut Vec<String>) -> Value {
    let mut out = endpoint_map(&node.tag, "anytls", &proxy.server, proxy.port);
    out.insert("password".to_owned(), Value::String(proxy.password.clone()));
    if let Some(interval) = proxy.idle_session_check_interval {
        out.insert(
            "idle-session-check-interval".to_owned(),
            common::duration_to_secs_value(interval),
        );
    }
    if let Some(timeout) = proxy.idle_session_timeout {
        out.insert(
            "idle-session-timeout".to_owned(),
            common::duration_to_secs_value(timeout),
        );
    }
    common::insert_opt_u32(&mut out, "min-idle-session", proxy.min_idle_session);
    common::emit_tls_fields(&mut out, &proxy.tls, false, false, &node.tag, warnings);
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_snell(
    node: &IrNode,
    proxy: &SnellProxy,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    if proxy.version != 4 {
        warnings.push(format!(
            "proxy \"{}\": skipped Snell version {} (only version 4 is supported)",
            node.tag, proxy.version
        ));
        return None;
    }

    let mut out = endpoint_map(&node.tag, "snell", &proxy.server, proxy.port);
    out.insert("psk".to_owned(), Value::String(proxy.psk.clone()));
    out.insert(
        "version".to_owned(),
        Value::Number(Number::from(proxy.version)),
    );
    common::insert_opt_bool(&mut out, "reuse", proxy.reuse);

    if proxy.obfs_mode.is_some()
        || proxy.obfs_host.is_some()
        || proxy.obfs_password.is_some()
        || proxy.obfs_version.is_some()
    {
        let mut obfs = Map::new();
        common::insert_opt_str(&mut obfs, "mode", proxy.obfs_mode.as_deref());
        common::insert_opt_str(&mut obfs, "host", proxy.obfs_host.as_deref());
        common::insert_opt_str(&mut obfs, "password", proxy.obfs_password.as_deref());
        common::insert_opt_u8(&mut obfs, "version", proxy.obfs_version);
        out.insert("obfs-opts".to_owned(), Value::Object(obfs));
    }
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Some(Value::Object(out))
}

pub(super) fn emit_tailscale(
    node: &IrNode,
    proxy: &TailscaleProxy,
    warnings: &mut Vec<String>,
) -> Value {
    let mut out = base_map(&node.tag, "tailscale");
    common::insert_opt_str(&mut out, "auth-key", proxy.auth_key.as_deref());
    common::insert_opt_str(&mut out, "control-url", proxy.control_url.as_deref());
    common::insert_opt_str(&mut out, "state-dir", proxy.state_directory.as_deref());
    common::insert_opt_bool(&mut out, "ephemeral", proxy.ephemeral);
    common::insert_opt_str(&mut out, "hostname", proxy.hostname.as_deref());
    common::insert_opt_bool(&mut out, "accept-routes", proxy.accept_routes);
    common::insert_opt_str(&mut out, "exit-node", proxy.exit_node.as_deref());
    common::insert_opt_bool(
        &mut out,
        "exit-node-allow-lan-access",
        proxy.exit_node_allow_lan_access,
    );
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Value::Object(out)
}

pub(super) fn emit_openvpn(
    node: &IrNode,
    proxy: &OpenVpnProxy,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    if let Some(dev) = proxy.dev.as_deref()
        && dev != "tun"
    {
        warnings.push(format!(
            "proxy \"{}\": skipped OpenVPN device \"{dev}\" (only \"tun\" is supported)",
            node.tag
        ));
        return None;
    }

    let mut out = endpoint_map(&node.tag, "openvpn", &proxy.server, proxy.port);
    common::insert_opt_str(&mut out, "dev", proxy.dev.as_deref());
    common::insert_opt_str(&mut out, "proto", proxy.proto.as_deref());
    common::insert_opt_str(&mut out, "username", proxy.username.as_deref());
    common::insert_opt_str(&mut out, "password", proxy.password.as_deref());
    if let Some(ca) = ir::join_pem_lines(&proxy.ca_pem) {
        out.insert("ca".to_owned(), Value::String(ca));
    }
    if let Some(cert) = ir::join_pem_lines(&proxy.client_certificate_pem) {
        out.insert("cert".to_owned(), Value::String(cert));
    }
    if let Some(key) = ir::join_pem_lines(&proxy.client_key_pem) {
        out.insert("key".to_owned(), Value::String(key));
    }
    if let Some(wrap) = &proxy.control_wrap
        && let Some(key) = ir::join_pem_lines(&wrap.key_pem)
    {
        let key_name = match wrap.wrap_type {
            OpenVpnControlWrapType::TlsAuth => "tls-auth",
            OpenVpnControlWrapType::TlsCrypt => "tls-crypt",
            OpenVpnControlWrapType::TlsCryptV2 => "tls-crypt-v2",
        };
        out.insert(key_name.to_owned(), Value::String(key));
        if wrap.wrap_type == OpenVpnControlWrapType::TlsAuth {
            common::insert_opt_str(&mut out, "key-direction", wrap.direction.as_deref());
        }
    }
    common::insert_string_list(&mut out, "data-ciphers", &proxy.data_ciphers);
    common::insert_opt_str(
        &mut out,
        "data-ciphers-fallback",
        proxy.data_ciphers_fallback.as_deref(),
    );
    common::insert_opt_str(&mut out, "auth", proxy.auth.as_deref());
    common::insert_opt_str(&mut out, "comp-lzo", proxy.compression_lzo.as_deref());
    common::insert_opt_u32(&mut out, "mtu", proxy.mtu);
    if let Some(ping) = proxy.ping_interval {
        out.insert("ping".to_owned(), common::duration_to_secs_value(ping));
    }
    if let Some(ping_restart) = proxy.ping_restart {
        out.insert(
            "ping-restart".to_owned(),
            common::duration_to_secs_value(ping_restart),
        );
    }
    if let Some(handshake) = proxy.handshake_window {
        out.insert(
            "handshake-timeout".to_owned(),
            common::duration_to_secs_value(handshake),
        );
    }
    common::emit_dial(&mut out, &node.dial, &node.tag, warnings);
    Some(Value::Object(out))
}
