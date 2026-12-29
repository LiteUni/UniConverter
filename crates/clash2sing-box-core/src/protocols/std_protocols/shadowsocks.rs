//! Shadowsocks converter, including SIP003 plugins and ShadowTLS two-outbound chains.

use serde_json::{Map, Value};

use super::validation;
use crate::common::{self, dial, multiplex};
use crate::envelope::{self, ConvertedProxy};
use crate::protocols::ProtocolError;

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
    version: Option<f64>,
}

fn parse_plugin_opts(proxy: &Map<String, Value>) -> Result<Option<PluginOpts<'_>>, ProtocolError> {
    let Some(opts) = common::optional_object(proxy, "plugin-opts", "plugin-opts")? else {
        return Ok(None);
    };
    Ok(Some(PluginOpts {
        mode: validation::optional_enum(opts, "mode", "plugin-opts.mode", PLUGIN_MODES)?,
        tls: common::optional_bool(opts, "tls", "plugin-opts.tls")?,
        host: common::optional_str(opts, "host", "plugin-opts.host")?,
        path: common::optional_str(opts, "path", "plugin-opts.path")?,
        mux: common::optional_bool(opts, "mux", "plugin-opts.mux")?,
        password: common::optional_str(opts, "password", "plugin-opts.password")?,
        version: validation::coerce_optional_number(opts, "version", "plugin-opts.version")?,
    }))
}

fn escape_sip003_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | ';' | '=') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

fn build_plugin_opts(plugin: Option<&str>, opts: Option<&PluginOpts<'_>>) -> Option<String> {
    let plugin_name = plugin?;
    if plugin_name == "shadow-tls" {
        return None;
    }
    let Some(opts) = opts else {
        return Some(String::new());
    };

    let mut parts = Vec::new();
    if let Some(mode) = opts.mode {
        parts.push(format!("mode={mode}"));
    }
    if let Some(host) = opts.host {
        parts.push(format!("host={}", escape_sip003_value(host)));
    }
    if plugin_name == "v2ray-plugin" {
        if opts.tls == Some(true) {
            parts.push("tls".to_owned());
        }
        if let Some(path) = opts.path {
            parts.push(format!("path={}", escape_sip003_value(path)));
        }
        if let Some(mux) = opts.mux {
            parts.push(format!("mux={mux}"));
        }
    }
    Some(parts.join(";"))
}

fn parse_udp_over_tcp_version(proxy: &Map<String, Value>) -> Result<Option<u64>, ProtocolError> {
    let Some(value) = proxy.get("udp-over-tcp-version").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match value.as_f64().map(f64::to_bits) {
        Some(bits) if bits == 1.0_f64.to_bits() => Ok(Some(1)),
        Some(bits) if bits == 2.0_f64.to_bits() => Ok(Some(2)),
        _ => Err(ProtocolError::field(
            "udp-over-tcp-version",
            "expected 1 or 2",
        )),
    }
}

fn build_udp_over_tcp(enabled: bool, version: Option<u64>) -> Option<Value> {
    if !enabled {
        return None;
    }
    let mut obj = Map::new();
    obj.insert("enabled".to_owned(), Value::Bool(true));
    if let Some(ver) = version {
        obj.insert("version".to_owned(), Value::Number(ver.into()));
    }
    Some(Value::Object(obj))
}

fn validate_shadow_tls_version(raw: Option<f64>) -> Result<u64, ProtocolError> {
    let version = raw.unwrap_or(1.0);
    match version.to_bits() {
        bits if bits == 1.0_f64.to_bits() => Ok(1),
        bits if bits == 2.0_f64.to_bits() => Ok(2),
        bits if bits == 3.0_f64.to_bits() => Ok(3),
        _ => Err(ProtocolError::new(format!(
            "sing-box does not support ShadowTLS version {}",
            validation::format_js_number(version)
        ))),
    }
}

pub(super) fn convert_shadowsocks(
    proxy: &Map<String, Value>,
) -> Result<ConvertedProxy, ProtocolError> {
    let name = common::required_str(proxy, "name", "name")?;
    let cipher = validation::required_enum(proxy, "cipher", "cipher", CIPHERS)?;
    let password = common::required_str(proxy, "password", "password")?;
    let plugin = validation::optional_enum(proxy, "plugin", "plugin", PLUGINS)?;
    let plugin_opts = parse_plugin_opts(proxy)?;
    let client_fp = common::optional_str(proxy, "client-fingerprint", "client-fingerprint")?;
    let udp_over_tcp_enabled =
        common::optional_bool(proxy, "udp-over-tcp", "udp-over-tcp")? == Some(true);
    let udp_over_tcp_version = parse_udp_over_tcp_version(proxy)?;
    let mux = multiplex::convert_multiplex(proxy.get("smux"))?;
    let uot = build_udp_over_tcp(udp_over_tcp_enabled, udp_over_tcp_version);

    if plugin == Some("shadow-tls") {
        let version = validate_shadow_tls_version(plugin_opts.as_ref().and_then(|o| o.version))?;
        let shell_tag = format!("{name}-shadowtls");

        // Validate dial fields once via header construction for the outer shell.
        let mut shell = validation::build_outbound_header(proxy, "shadowtls")?;
        shell.insert("tag".to_owned(), Value::String(shell_tag.clone()));
        shell.insert("version".to_owned(), Value::Number(version.into()));
        if let Some(shell_pass) = plugin_opts.as_ref().and_then(|o| o.password) {
            shell.insert("password".to_owned(), Value::String(shell_pass.to_owned()));
        }

        let mut shell_tls = Map::new();
        shell_tls.insert("enabled".to_owned(), Value::Bool(true));
        if let Some(host) = plugin_opts.as_ref().and_then(|o| o.host) {
            shell_tls.insert("server_name".to_owned(), Value::String(host.to_owned()));
        }
        if let Some(fingerprint) = client_fp {
            let mut utls = Map::new();
            utls.insert("enabled".to_owned(), Value::Bool(true));
            utls.insert(
                "fingerprint".to_owned(),
                Value::String(fingerprint.to_owned()),
            );
            shell_tls.insert("utls".to_owned(), Value::Object(utls));
        }
        shell.insert("tls".to_owned(), Value::Object(shell_tls));

        // The inner outbound reaches the server through the ShadowTLS shell via detour.
        let mut inner = Map::new();
        inner.insert("type".to_owned(), Value::String("shadowsocks".to_owned()));
        inner.insert("tag".to_owned(), Value::String(name.to_owned()));
        inner.insert("method".to_owned(), Value::String(cipher.to_owned()));
        inner.insert("password".to_owned(), Value::String(password.to_owned()));
        common::insert_if_some(&mut inner, "multiplex", mux);
        common::insert_if_some(&mut inner, "udp_over_tcp", uot);
        inner.insert("detour".to_owned(), Value::String(shell_tag));
        dial::insert_network_field(&mut inner, proxy)?;

        return Ok(envelope::as_chain(
            Value::Object(inner),
            Value::Object(shell),
        ));
    }

    let mut out = validation::build_outbound_header(proxy, "shadowsocks")?;
    dial::insert_network_field(&mut out, proxy)?;
    out.insert("method".to_owned(), Value::String(cipher.to_owned()));
    out.insert("password".to_owned(), Value::String(password.to_owned()));
    if let Some(plugin_name) = plugin {
        let mapped = if plugin_name == "obfs" {
            "obfs-local"
        } else {
            plugin_name
        };
        out.insert("plugin".to_owned(), Value::String(mapped.to_owned()));
    }
    if let Some(formatted) = build_plugin_opts(plugin, plugin_opts.as_ref()) {
        out.insert("plugin_opts".to_owned(), Value::String(formatted));
    }
    common::insert_if_some(&mut out, "multiplex", mux);
    common::insert_if_some(&mut out, "udp_over_tcp", uot);

    Ok(envelope::as_outbound(Value::Object(out)))
}
