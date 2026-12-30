//! Clash parser for Shadowsocks (`ss`), SIP003 plugins, and unfolded `shadow-tls` chains.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::super::common;
use crate::ir::{
    DialOptions, IrNode, IrProtocol, ShadowTlsProxy, ShadowsocksProxy, Sip003Plugin, TlsOptions,
};
use crate::wire::helpers::{self, FieldError};

const CIPHERS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
];

const PLUGINS: &[&str] = &["obfs", "v2ray-plugin", "shadow-tls"];
const PLUGIN_MODES: &[&str] = &["http", "tls", "websocket"];

struct PluginOpts<'a> {
    mode: Option<&'a str>,
    tls: Option<bool>,
    host: Option<&'a str>,
    path: Option<&'a str>,
    mux: Option<bool>,
    password: Option<&'a str>,
    version: Option<u8>,
}

fn parse_plugin_opts(proxy: &Map<String, Value>) -> Result<Option<PluginOpts<'_>>, FieldError> {
    let Some(opts) = helpers::optional_object(proxy, "plugin-opts", "plugin-opts")? else {
        return Ok(None);
    };
    Ok(Some(PluginOpts {
        mode: common::optional_enum_str(opts, "mode", "plugin-opts.mode", PLUGIN_MODES)?,
        tls: helpers::optional_bool(opts, "tls", "plugin-opts.tls")?,
        host: helpers::optional_str(opts, "host", "plugin-opts.host")?,
        path: helpers::optional_str(opts, "path", "plugin-opts.path")?,
        mux: helpers::optional_bool(opts, "mux", "plugin-opts.mux")?,
        password: helpers::optional_str(opts, "password", "plugin-opts.password")?,
        version: common::coerce_optional_u8(opts, "version", "plugin-opts.version")?,
    }))
}

fn build_sip003_plugin(plugin: &str, opts: Option<&PluginOpts<'_>>) -> Sip003Plugin {
    let name = if plugin == "obfs" {
        "obfs-local".to_owned()
    } else {
        plugin.to_owned()
    };
    let is_v2ray = plugin == "v2ray-plugin";
    Sip003Plugin {
        name,
        mode: opts.and_then(|o| o.mode.map(str::to_owned)),
        host: opts.and_then(|o| o.host.map(str::to_owned)),
        path: is_v2ray
            .then(|| opts.and_then(|o| o.path.map(str::to_owned)))
            .flatten(),
        tls: is_v2ray.then(|| opts.and_then(|o| o.tls)).flatten(),
        mux: is_v2ray.then(|| opts.and_then(|o| o.mux)).flatten(),
        extra: BTreeMap::new(),
    }
}

pub(super) fn parse_shadowsocks(proxy: &Map<String, Value>) -> Result<Vec<IrNode>, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let server = helpers::required_str(proxy, "server", "server")?;
    let port = helpers::required_u16_port(proxy, "port", "port")?;
    let cipher = common::required_enum_str(proxy, "cipher", "cipher", CIPHERS)?;
    let password = helpers::required_str(proxy, "password", "password")?;
    let plugin = common::optional_enum_str(proxy, "plugin", "plugin", PLUGINS)?;
    let plugin_opts = parse_plugin_opts(proxy)?;
    let client_fp = helpers::optional_str(proxy, "client-fingerprint", "client-fingerprint")?;
    let udp_over_tcp = common::parse_udp_over_tcp(proxy)?;
    let multiplex = common::parse_multiplex(proxy.get("smux"))?;
    let dial = common::parse_dial(proxy)?;

    if plugin == Some("shadow-tls") {
        let version = plugin_opts.as_ref().and_then(|o| o.version).unwrap_or(1);
        if !matches!(version, 1..=3) {
            return Err(FieldError::new(format!(
                "unsupported ShadowTLS version {version} (expected 1..=3)"
            )));
        }

        let shell_tag = format!("{name}-shadowtls");
        let shell_tls = TlsOptions {
            enabled: true,
            server_name: plugin_opts.as_ref().and_then(|o| o.host.map(str::to_owned)),
            utls_fingerprint: client_fp.map(str::to_owned),
            ..TlsOptions::default()
        };
        let udp_enabled = dial.udp_enabled;
        let shell_dial = DialOptions {
            udp_enabled: None,
            ..dial
        };
        let inner_dial = DialOptions {
            detour: Some(shell_tag.clone()),
            udp_enabled,
            ..DialOptions::default()
        };

        let inner = IrNode {
            tag: name.to_owned(),
            protocol: IrProtocol::Shadowsocks(ShadowsocksProxy {
                server: None,
                port: None,
                cipher: cipher.to_owned(),
                password: password.to_owned(),
                plugin: None,
                udp_over_tcp,
                multiplex,
            }),
            dial: inner_dial,
            auxiliary: false,
        };
        let shell = IrNode {
            tag: shell_tag,
            protocol: IrProtocol::ShadowTls(ShadowTlsProxy {
                server: server.to_owned(),
                port,
                version,
                password: plugin_opts
                    .as_ref()
                    .and_then(|o| o.password.map(str::to_owned)),
                tls: shell_tls,
            }),
            dial: shell_dial,
            auxiliary: true,
        };
        return Ok(vec![inner, shell]);
    }

    Ok(vec![IrNode {
        tag: name.to_owned(),
        protocol: IrProtocol::Shadowsocks(ShadowsocksProxy {
            server: Some(server.to_owned()),
            port: Some(port),
            cipher: cipher.to_owned(),
            password: password.to_owned(),
            plugin: plugin.map(|name| build_sip003_plugin(name, plugin_opts.as_ref())),
            udp_over_tcp,
            multiplex,
        }),
        dial,
        auxiliary: false,
    }])
}
