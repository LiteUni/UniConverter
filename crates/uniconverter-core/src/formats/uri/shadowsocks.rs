//! Shadowsocks share URI (`ss://`) parser (SIP002, plaintext 2022, legacy Base64) and emitter.

use std::collections::BTreeMap;

use crate::formats::uri::common::{self, InlineShadowTlsSpec, PLUGIN_ENCODE_SET, QueryParams};
use crate::ir::{IrNode, IrProtocol, ShadowTlsProxy, ShadowsocksProxy, Sip003Plugin};
use crate::wire::base64_text::{self, MAX_BASE64_OUTPUT_BYTES};

/// Upper bound when decoding SIP002 or legacy `ss://` Base64 credentials.
const MAX_SS_CRED_BYTES: usize = 64 * 1024;

pub(crate) fn parse(raw: &str) -> Result<Vec<IrNode>, &'static str> {
    let (_, after_scheme) = raw.split_once("://").ok_or("missing scheme separator")?;
    let (before_hash, raw_fragment) = after_scheme
        .split_once('#')
        .map_or((after_scheme, None), |(l, r)| (l, Some(r)));
    let (before_query, raw_query) = before_hash
        .split_once('?')
        .map_or((before_hash, None), |(l, r)| (l, Some(r)));

    let fragment = raw_fragment
        .map(common::percent_decode)
        .transpose()?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let (cipher, password, host, port) =
        if let Some((userinfo, host_and_path)) = before_query.rsplit_once('@') {
            let host_port = strip_optional_root_slash(host_and_path)?;
            let (host, port) = common::parse_host_port(host_port)?;
            let (cipher, password) = parse_sip002_userinfo(userinfo)?;
            (cipher, password, host, port)
        } else {
            // Legacy whole-URI Base64 may contain '/' inside the encoded payload.
            let b64_body = before_query.strip_suffix('/').unwrap_or(before_query);
            parse_legacy_whole_uri(b64_body)?
        };

    if cipher.is_empty() {
        return Err("missing Shadowsocks cipher");
    }
    if password.is_empty() {
        return Err("missing Shadowsocks password");
    }

    let query = QueryParams::parse(raw_query.unwrap_or(""));
    let plugin = query.get("plugin").map(parse_sip003_plugin).transpose()?;
    let tag = fragment.unwrap_or_else(|| format!("ss-{}", common::format_host_port(&host, port)));

    if let Some(ref plg) = plugin
        && plg.name == "shadow-tls"
    {
        let spec = extract_shadowtls_from_plugin(plg)?;
        let stls_node = common::build_shadowtls_node(&tag, &host, port, spec);
        let mut ss_node = IrNode::new(
            tag,
            IrProtocol::Shadowsocks(ShadowsocksProxy {
                server: None,
                port: None,
                cipher,
                password,
                plugin: None,
                udp_over_tcp: None,
                multiplex: None,
            }),
        );
        ss_node.dial.detour = Some(stls_node.tag.clone());
        return Ok(vec![ss_node, stls_node]);
    }

    Ok(vec![IrNode::new(
        tag,
        IrProtocol::Shadowsocks(ShadowsocksProxy {
            server: Some(host),
            port: Some(port),
            cipher,
            password,
            plugin,
            udp_over_tcp: None,
            multiplex: None,
        }),
    )])
}

fn strip_optional_root_slash(raw: &str) -> Result<&str, &'static str> {
    if let Some((head, tail)) = raw.split_once('/') {
        if tail.is_empty() {
            Ok(head)
        } else {
            Err("ss URI must not include a path")
        }
    } else {
        Ok(raw)
    }
}

fn parse_sip002_userinfo(userinfo: &str) -> Result<(String, String), &'static str> {
    if userinfo.is_empty() {
        return Err("missing Shadowsocks credentials");
    }
    if let Some((raw_cipher, raw_pass)) = userinfo.split_once(':') {
        let cipher = common::percent_decode(raw_cipher)?;
        let password = common::percent_decode(raw_pass)?;
        return Ok((cipher, password));
    }
    let decoded =
        base64_text::decode_utf8(userinfo, MAX_SS_CRED_BYTES.min(MAX_BASE64_OUTPUT_BYTES))
            .map_err(|_err| "invalid Shadowsocks Base64 userinfo")?;
    let (cipher, password) = decoded
        .split_once(':')
        .ok_or("Shadowsocks userinfo missing cipher:password separator")?;
    Ok((cipher.to_owned(), password.to_owned()))
}

fn parse_legacy_whole_uri(b64_body: &str) -> Result<(String, String, String, u16), &'static str> {
    let decoded =
        base64_text::decode_utf8(b64_body, MAX_SS_CRED_BYTES.min(MAX_BASE64_OUTPUT_BYTES))
            .map_err(|_err| "invalid legacy Shadowsocks Base64 payload")?;
    let (creds, host_port) = decoded
        .rsplit_once('@')
        .ok_or("legacy Shadowsocks URI missing host separator")?;
    let (cipher, password) = creds
        .split_once(':')
        .ok_or("legacy Shadowsocks URI missing cipher:password separator")?;
    let (host, port) = common::parse_host_port(host_port)?;
    Ok((cipher.to_owned(), password.to_owned(), host, port))
}

fn parse_sip003_plugin(raw: &str) -> Result<Sip003Plugin, &'static str> {
    let segments = common::split_sip003_segments(raw);
    let Some(name) = segments.first().map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return Err("empty SIP003 plugin name");
    };
    let is_obfs = matches!(name, "obfs-local" | "simple-obfs");
    let mut mode = None;
    let mut host = None;
    let mut path = None;
    let mut tls = None;
    let mut mux = None;
    let mut extra = BTreeMap::new();

    for seg in segments.iter().skip(1) {
        if seg.is_empty() {
            continue;
        }
        let Some((key, val)) = seg.split_once('=') else {
            match seg.as_str() {
                "tls" => tls = Some(true),
                "mux" => mux = Some(true),
                other => {
                    extra.insert(other.to_owned(), String::new());
                }
            }
            continue;
        };
        match (is_obfs, key) {
            (true, "obfs") | (false, "mode") => mode = Some(val.to_owned()),
            (true, "obfs-host") | (false, "host") => host = Some(val.to_owned()),
            (false, "path") => path = Some(val.to_owned()),
            (false, "tls") => tls = Some(common::parse_bool(val)?),
            (false, "mux") => mux = Some(common::parse_bool(val)?),
            _ => {
                extra.insert(key.to_owned(), val.to_owned());
            }
        }
    }

    Ok(Sip003Plugin {
        name: name.to_owned(),
        mode,
        host,
        path,
        tls,
        mux,
        extra,
    })
}

fn extract_shadowtls_from_plugin(
    plugin: &Sip003Plugin,
) -> Result<InlineShadowTlsSpec, &'static str> {
    let version = match plugin.extra.get("version") {
        Some(raw) => raw
            .trim()
            .parse::<u8>()
            .map_err(|_err| "invalid shadow-tls plugin version")?,
        None => 3,
    };
    let password = plugin.extra.get("password").cloned();
    let sni = plugin.host.clone();
    common::validate_shadowtls(version, password.as_deref())?;
    Ok(InlineShadowTlsSpec {
        version,
        password,
        sni,
    })
}

fn format_sip003_plugin(plugin: &Sip003Plugin) -> String {
    let mut parts = vec![common::escape_sip003(&plugin.name)];
    let is_obfs = matches!(plugin.name.as_str(), "obfs-local" | "simple-obfs");
    if let Some(mode) = &plugin.mode {
        let key = if is_obfs { "obfs" } else { "mode" };
        parts.push(format!("{key}={}", common::escape_sip003(mode)));
    }
    if let Some(host) = &plugin.host {
        let key = if is_obfs { "obfs-host" } else { "host" };
        parts.push(format!("{key}={}", common::escape_sip003(host)));
    }
    if let Some(path) = &plugin.path {
        parts.push(format!("path={}", common::escape_sip003(path)));
    }
    if plugin.tls == Some(true) {
        parts.push("tls".to_owned());
    }
    if plugin.mux == Some(true) {
        parts.push("mux".to_owned());
    }
    for (key, val) in &plugin.extra {
        if val.is_empty() {
            parts.push(common::escape_sip003(key));
        } else {
            parts.push(format!(
                "{}={}",
                common::escape_sip003(key),
                common::escape_sip003(val)
            ));
        }
    }
    parts.join(";")
}

fn format_shadowtls_plugin(stls: &ShadowTlsProxy) -> String {
    let mut parts = vec!["shadow-tls".to_owned()];
    if let Some(sni) = &stls.tls.server_name
        && !sni.is_empty()
    {
        parts.push(format!("host={}", common::escape_sip003(sni)));
    }
    if let Some(password) = &stls.password
        && !password.is_empty()
    {
        parts.push(format!("password={}", common::escape_sip003(password)));
    }
    parts.push(format!("version={}", stls.version));
    parts.join(";")
}

pub(crate) fn emit(
    node: &IrNode,
    proxy: &ShadowsocksProxy,
    shadowtls: Option<(&IrNode, &ShadowTlsProxy)>,
    warnings: &mut Vec<String>,
) -> Result<String, &'static str> {
    let (host, port, plugin_str) = if let Some((stls_node, stls)) = shadowtls {
        if proxy.plugin.is_some() {
            return Err("cannot combine existing SIP003 plugin with shadow-tls in URI");
        }
        common::validate_shadowtls_for_emit(stls_node, stls)?;
        (
            stls.server.as_str(),
            stls.port,
            Some(format_shadowtls_plugin(stls)),
        )
    } else {
        let host = proxy
            .server
            .as_deref()
            .ok_or("shadowsocks node is missing server")?;
        let port = proxy.port.ok_or("shadowsocks node is missing port")?;
        let plugin_str = proxy.plugin.as_ref().map(format_sip003_plugin);
        (host, port, plugin_str)
    };

    if proxy.udp_over_tcp.is_some() {
        warnings.push(format!(
            "node \"{}\": omitted udp_over_tcp option not representable in SIP002 URI",
            node.tag
        ));
    }
    if proxy.multiplex.is_some() {
        warnings.push(format!(
            "node \"{}\": omitted multiplex settings not representable in SIP002 URI",
            node.tag
        ));
    }

    // SIP002 requires percent-encoded plaintext userinfo for AEAD-2022 ciphers.
    let userinfo = if proxy.cipher.starts_with("2022-") {
        format!(
            "{}:{}",
            common::encode_userinfo(&proxy.cipher),
            common::encode_userinfo(&proxy.password)
        )
    } else {
        let creds = format!("{}:{}", proxy.cipher, proxy.password);
        base64_text::encode_url_safe_no_pad(creds.as_bytes())
    };
    let mut out = String::new();
    out.push_str("ss://");
    out.push_str(&userinfo);
    out.push('@');
    out.push_str(&common::format_host_port(host, port));
    if let Some(plugin) = plugin_str {
        out.push_str("/?plugin=");
        let encoded = percent_encoding::utf8_percent_encode(&plugin, PLUGIN_ENCODE_SET).to_string();
        out.push_str(&encoded);
    }
    if !node.tag.is_empty() {
        out.push('#');
        out.push_str(&common::encode_fragment(&node.tag));
    }
    Ok(out)
}
