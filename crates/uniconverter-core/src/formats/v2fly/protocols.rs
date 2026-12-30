//! V2Fly v5 (`JSONv5`) protocol parsers and emitters.

use serde_json::{Map, Value};

use crate::formats::v2fly::common;
use crate::formats::v2fly::stream::{self, ParsedStream};
use crate::ir::{
    DialOptions, HttpProxy, Hysteria2Proxy, IrProtocol, MultiplexOptions, ShadowsocksProxy,
    Socks5Proxy, TlsOptions, TrojanProxy, VlessProxy, VmessProxy,
};
use crate::wire::helpers::{self, FieldError};

pub(super) fn parse_protocol(
    protocol: &str,
    settings: Option<&Map<String, Value>>,
    stream: ParsedStream,
    mux: Option<MultiplexOptions>,
    dial: &mut DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<IrProtocol>, FieldError> {
    match protocol {
        "freedom" => {
            if dial.ip_version.is_none()
                && let Some(s) = settings
                && let Some(strategy) =
                    common::optional_non_empty_str(s, "domainStrategy", "settings.domainStrategy")?
            {
                dial.ip_version = common::parse_ip_strategy(strategy)?;
            }
            Ok(Some(IrProtocol::Direct))
        }
        "blackhole" => Ok(Some(IrProtocol::Block)),
        "vmess" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Vmess(Box::new(parse_vmess(
                s, stream, mux,
            )?))))
        }
        "vless" => {
            let s = require_settings(settings)?;
            parse_vless(s, stream, mux, tag, warnings)
        }
        "trojan" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Trojan(Box::new(parse_trojan(
                s, stream, mux,
            )?))))
        }
        "shadowsocks" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Shadowsocks(parse_shadowsocks(s, mux)?)))
        }
        "socks" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Socks5(parse_socks(s, stream.tls)?)))
        }
        "http" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Http(parse_http(s, stream.tls)?)))
        }
        "hysteria2" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Hysteria2(parse_hysteria2(
                s, stream, tag, warnings,
            )?)))
        }
        other => {
            warnings.push(format!(
                "skipping outbound \"{tag}\": unsupported V2Fly v5 protocol \"{other}\""
            ));
            Ok(None)
        }
    }
}

fn require_settings(
    settings: Option<&Map<String, Value>>,
) -> Result<&Map<String, Value>, FieldError> {
    settings.ok_or_else(|| FieldError::field("settings", "missing required settings object"))
}

fn parse_vmess(
    s: &Map<String, Value>,
    stream: ParsedStream,
    mux: Option<MultiplexOptions>,
) -> Result<VmessProxy, FieldError> {
    let server = helpers::required_str(s, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(s, "port", "settings.port")?;
    let uuid = helpers::required_str(s, "uuid", "settings.uuid")?.to_owned();
    let alter_id = helpers::optional_u32(s, "alterId", "settings.alterId")?.unwrap_or(0);
    let cipher = common::optional_non_empty_str(s, "security", "settings.security")?
        .unwrap_or("auto")
        .to_owned();
    Ok(VmessProxy {
        server,
        port,
        uuid,
        alter_id,
        cipher,
        global_padding: None,
        authenticated_length: None,
        packet_encoding: None,
        transport: stream.transport,
        tls: stream.tls,
        multiplex: mux,
    })
}

fn parse_vless(
    s: &Map<String, Value>,
    stream: ParsedStream,
    mux: Option<MultiplexOptions>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<IrProtocol>, FieldError> {
    if common::optional_non_empty_str(s, "flow", "settings.flow")?.is_some() {
        warnings.push(format!(
            "skipping outbound \"{tag}\": VLESS flow is unsupported in V2Fly v5"
        ));
        return Ok(None);
    }
    if common::optional_non_empty_str(s, "encryption", "settings.encryption")?
        .is_some_and(|enc| enc != "none")
    {
        warnings.push(format!(
            "skipping outbound \"{tag}\": VLESS encryption is unsupported in V2Fly v5"
        ));
        return Ok(None);
    }
    let server = helpers::required_str(s, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(s, "port", "settings.port")?;
    let uuid = helpers::required_str(s, "uuid", "settings.uuid")?.to_owned();
    Ok(Some(IrProtocol::Vless(Box::new(VlessProxy {
        server,
        port,
        uuid,
        flow: None,
        encryption: None,
        packet_encoding: None,
        client_version: None,
        transport: stream.transport,
        tls: stream.tls,
        multiplex: mux,
    }))))
}

fn parse_trojan(
    s: &Map<String, Value>,
    stream: ParsedStream,
    mux: Option<MultiplexOptions>,
) -> Result<TrojanProxy, FieldError> {
    let server = helpers::required_str(s, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(s, "port", "settings.port")?;
    let password = helpers::required_str(s, "password", "settings.password")?.to_owned();
    Ok(TrojanProxy {
        server,
        port,
        password,
        transport: stream.transport,
        tls: stream.tls,
        multiplex: mux,
    })
}

fn parse_shadowsocks(
    s: &Map<String, Value>,
    mux: Option<MultiplexOptions>,
) -> Result<ShadowsocksProxy, FieldError> {
    let server = helpers::required_str(s, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(s, "port", "settings.port")?;
    let method = helpers::required_str(s, "method", "settings.method")?;
    let cipher = common::parse_ss_cipher(method)?.to_owned();
    let password = helpers::required_str(s, "password", "settings.password")?.to_owned();
    Ok(ShadowsocksProxy {
        server: Some(server),
        port: Some(port),
        cipher,
        password,
        plugin: None,
        udp_over_tcp: None,
        multiplex: mux,
    })
}

fn parse_socks(s: &Map<String, Value>, tls: Option<TlsOptions>) -> Result<Socks5Proxy, FieldError> {
    let server = helpers::required_str(s, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(s, "port", "settings.port")?;
    let username = common::optional_non_empty_str(s, "user", "settings.user")?.map(str::to_owned);
    let password = common::optional_non_empty_str(s, "pass", "settings.pass")?.map(str::to_owned);
    Ok(Socks5Proxy {
        server,
        port,
        username,
        password,
        tls,
    })
}

fn parse_http(s: &Map<String, Value>, tls: Option<TlsOptions>) -> Result<HttpProxy, FieldError> {
    let server = helpers::required_str(s, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(s, "port", "settings.port")?;
    let username = common::optional_non_empty_str(s, "user", "settings.user")?.map(str::to_owned);
    let password = common::optional_non_empty_str(s, "pass", "settings.pass")?.map(str::to_owned);
    Ok(HttpProxy {
        server,
        port,
        username,
        password,
        tls,
    })
}

fn parse_hysteria2(
    s: &Map<String, Value>,
    stream: ParsedStream,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Hysteria2Proxy, FieldError> {
    let servers = s
        .get("server")
        .and_then(Value::as_array)
        .ok_or_else(|| FieldError::field("settings.server", "missing required server array"))?;
    let Some(first) = servers.first() else {
        return Err(FieldError::field(
            "settings.server",
            "server array must not be empty",
        ));
    };
    if servers.len() > 1 {
        warnings.push(format!(
            "v2fly outbound \"{tag}\": only the first entry in settings.server is imported"
        ));
    }
    let server_obj = first
        .as_object()
        .ok_or_else(|| FieldError::field("settings.server.0", "expected object"))?;
    let server =
        helpers::required_str(server_obj, "address", "settings.server.0.address")?.to_owned();
    let port = helpers::required_u16_port(server_obj, "port", "settings.server.0.port")?;

    if !stream.is_hysteria2 {
        return Err(FieldError::field(
            "streamSettings.transport",
            "expected \"hysteria2\" transport for hysteria2 outbound",
        ));
    }
    let password = stream.hysteria2_password.ok_or_else(|| {
        FieldError::field(
            "streamSettings.transportSettings.password",
            "missing hysteria2 password",
        )
    })?;
    if stream.explicit_no_security {
        return Err(FieldError::field(
            "streamSettings.security",
            "hysteria2 requires TLS security",
        ));
    }
    let tls = stream.tls.unwrap_or_else(|| TlsOptions {
        enabled: true,
        ..TlsOptions::default()
    });
    Ok(Hysteria2Proxy {
        server,
        port,
        server_ports: Vec::new(),
        hop_interval: None,
        up_mbps: None,
        down_mbps: None,
        password,
        obfs_salamander_password: None,
        tls,
    })
}

pub(super) struct EmittedOutbound {
    pub(super) protocol: &'static str,
    pub(super) settings: Option<Map<String, Value>>,
    pub(super) stream_settings: Option<Map<String, Value>>,
    pub(super) mux: Option<Value>,
}

pub(super) fn emit_protocol(
    protocol: &IrProtocol,
    dial: &DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<EmittedOutbound> {
    match protocol {
        IrProtocol::Direct => Some(emit_direct(dial)),
        IrProtocol::Block => Some(EmittedOutbound {
            protocol: "blackhole",
            settings: None,
            stream_settings: None,
            mux: None,
        }),
        IrProtocol::Vmess(p) => emit_vmess(p, dial, tag, warnings),
        IrProtocol::Vless(p) => emit_vless(p, dial, tag, warnings),
        IrProtocol::Trojan(p) => emit_trojan(p, dial, tag, warnings),
        IrProtocol::Shadowsocks(p) => emit_shadowsocks(p, dial, tag, warnings),
        IrProtocol::Socks5(p) => emit_socks(p, dial, tag, warnings),
        IrProtocol::Http(p) => emit_http(p, dial, tag, warnings),
        IrProtocol::Hysteria2(p) => emit_hysteria2(p, dial, tag, warnings),
        IrProtocol::Naive(_) => {
            warnings.push(format!(
                "skipping outbound \"{tag}\": V2Fly v5 does not support NaiveProxy"
            ));
            None
        }
        other => {
            warnings.push(format!(
                "skipping outbound \"{tag}\": protocol \"{}\" is unsupported in V2Fly v5",
                other.protocol_name()
            ));
            None
        }
    }
}

fn emit_direct(dial: &DialOptions) -> EmittedOutbound {
    let stream_settings = stream::emit_socket_settings(dial).map(|opt| {
        let mut st = Map::new();
        st.insert("socketSettings".to_owned(), Value::Object(opt));
        st
    });
    EmittedOutbound {
        protocol: "freedom",
        settings: None,
        stream_settings,
        mux: None,
    }
}

fn emit_vmess(
    p: &VmessProxy,
    dial: &DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<EmittedOutbound> {
    // V2Fly v5 jsonv5 SimplifiedConfig only accepts address, port, and uuid.
    if p.alter_id != 0 {
        warnings.push(format!(
            "skipping outbound \"{tag}\": non-zero VMess alterId is unsupported in V2Fly v5"
        ));
        return None;
    }
    if !p.cipher.is_empty() && !p.cipher.eq_ignore_ascii_case("auto") {
        warnings.push(format!(
            "skipping outbound \"{tag}\": explicit non-auto VMess cipher is unsupported in V2Fly v5"
        ));
        return None;
    }
    let stream_settings =
        stream::emit_stream_settings(p.transport.as_ref(), p.tls.as_ref(), dial, tag, warnings);
    if should_abort_stream(
        p.transport.as_ref(),
        p.tls.as_ref(),
        stream_settings.as_ref(),
    ) {
        return None;
    }
    let mut s = Map::new();
    s.insert("address".to_owned(), Value::String(p.server.clone()));
    s.insert("port".to_owned(), Value::from(p.port));
    s.insert("uuid".to_owned(), Value::String(p.uuid.clone()));
    Some(EmittedOutbound {
        protocol: "vmess",
        settings: Some(s),
        stream_settings,
        mux: p
            .multiplex
            .as_ref()
            .map(|m| stream::emit_mux(m, tag, warnings)),
    })
}

fn emit_trojan(
    p: &TrojanProxy,
    dial: &DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<EmittedOutbound> {
    let stream_settings =
        stream::emit_stream_settings(p.transport.as_ref(), p.tls.as_ref(), dial, tag, warnings);
    if should_abort_stream(
        p.transport.as_ref(),
        p.tls.as_ref(),
        stream_settings.as_ref(),
    ) {
        return None;
    }
    let mut s = Map::new();
    s.insert("address".to_owned(), Value::String(p.server.clone()));
    s.insert("port".to_owned(), Value::from(p.port));
    s.insert("password".to_owned(), Value::String(p.password.clone()));
    Some(EmittedOutbound {
        protocol: "trojan",
        settings: Some(s),
        stream_settings,
        mux: p
            .multiplex
            .as_ref()
            .map(|m| stream::emit_mux(m, tag, warnings)),
    })
}

fn emit_socks(
    p: &Socks5Proxy,
    dial: &DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<EmittedOutbound> {
    let stream_settings = stream::emit_stream_settings(None, p.tls.as_ref(), dial, tag, warnings);
    if should_abort_stream(None, p.tls.as_ref(), stream_settings.as_ref()) {
        return None;
    }
    let mut s = Map::new();
    s.insert("address".to_owned(), Value::String(p.server.clone()));
    s.insert("port".to_owned(), Value::from(p.port));
    common::insert_str(&mut s, "user", p.username.as_deref());
    common::insert_str(&mut s, "pass", p.password.as_deref());
    Some(EmittedOutbound {
        protocol: "socks",
        settings: Some(s),
        stream_settings,
        mux: None,
    })
}

fn emit_http(
    p: &HttpProxy,
    dial: &DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<EmittedOutbound> {
    let stream_settings = stream::emit_stream_settings(None, p.tls.as_ref(), dial, tag, warnings);
    if should_abort_stream(None, p.tls.as_ref(), stream_settings.as_ref()) {
        return None;
    }
    let mut s = Map::new();
    s.insert("address".to_owned(), Value::String(p.server.clone()));
    s.insert("port".to_owned(), Value::from(p.port));
    common::insert_str(&mut s, "user", p.username.as_deref());
    common::insert_str(&mut s, "pass", p.password.as_deref());
    Some(EmittedOutbound {
        protocol: "http",
        settings: Some(s),
        stream_settings,
        mux: None,
    })
}

fn should_abort_stream(
    transport: Option<&crate::ir::Transport>,
    tls: Option<&TlsOptions>,
    emitted: Option<&Map<String, Value>>,
) -> bool {
    let needed = transport.is_some() || tls.is_some_and(|t| t.enabled || t.reality.is_some());
    needed && emitted.is_none()
}

fn emit_vless(
    p: &VlessProxy,
    dial: &DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<EmittedOutbound> {
    if p.flow.as_deref().is_some_and(|f| !f.is_empty()) {
        warnings.push(format!(
            "skipping outbound \"{tag}\": VLESS flow is unsupported in V2Fly v5"
        ));
        return None;
    }
    if p.encryption
        .as_deref()
        .is_some_and(|e| !e.is_empty() && e != "none")
    {
        warnings.push(format!(
            "skipping outbound \"{tag}\": VLESS encryption is unsupported in V2Fly v5"
        ));
        return None;
    }
    let stream_settings =
        stream::emit_stream_settings(p.transport.as_ref(), p.tls.as_ref(), dial, tag, warnings);
    if should_abort_stream(
        p.transport.as_ref(),
        p.tls.as_ref(),
        stream_settings.as_ref(),
    ) {
        return None;
    }
    let mut s = Map::new();
    s.insert("address".to_owned(), Value::String(p.server.clone()));
    s.insert("port".to_owned(), Value::from(p.port));
    s.insert("uuid".to_owned(), Value::String(p.uuid.clone()));
    Some(EmittedOutbound {
        protocol: "vless",
        settings: Some(s),
        stream_settings,
        mux: p
            .multiplex
            .as_ref()
            .map(|m| stream::emit_mux(m, tag, warnings)),
    })
}

fn emit_shadowsocks(
    p: &ShadowsocksProxy,
    dial: &DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<EmittedOutbound> {
    let (Some(server), Some(port)) = (p.server.as_deref(), p.port) else {
        warnings.push(format!(
            "skipping outbound \"{tag}\": Shadowsocks without server/port is unsupported in V2Fly v5"
        ));
        return None;
    };
    if p.plugin.is_some() {
        warnings.push(format!(
            "skipping outbound \"{tag}\": Shadowsocks SIP003 plugins are unsupported in V2Fly v5"
        ));
        return None;
    }
    let Some(cipher) = common::emit_ss_cipher(&p.cipher) else {
        warnings.push(format!(
            "skipping outbound \"{tag}\": Shadowsocks cipher \"{}\" is unsupported in V2Fly v5",
            p.cipher
        ));
        return None;
    };
    if p.udp_over_tcp.is_some() {
        warnings.push(format!(
            "v2fly outbound \"{tag}\": omitting unsupported Shadowsocks UDP-over-TCP setting"
        ));
    }
    let mut s = Map::new();
    s.insert("address".to_owned(), Value::String(server.to_owned()));
    s.insert("port".to_owned(), Value::from(port));
    s.insert("method".to_owned(), Value::String(cipher.to_owned()));
    s.insert("password".to_owned(), Value::String(p.password.clone()));
    let stream_settings = stream::emit_socket_settings(dial).map(|opt| {
        let mut st = Map::new();
        st.insert("socketSettings".to_owned(), Value::Object(opt));
        st
    });
    Some(EmittedOutbound {
        protocol: "shadowsocks",
        settings: Some(s),
        stream_settings,
        mux: p
            .multiplex
            .as_ref()
            .map(|m| stream::emit_mux(m, tag, warnings)),
    })
}

fn emit_hysteria2(
    p: &Hysteria2Proxy,
    dial: &DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<EmittedOutbound> {
    if p.obfs_salamander_password.is_some() {
        warnings.push(format!(
            "skipping outbound \"{tag}\": Hysteria2 Salamander obfuscation is unsupported in V2Fly v5"
        ));
        return None;
    }
    if !p.server_ports.is_empty() || p.hop_interval.is_some() {
        warnings.push(format!(
            "v2fly outbound \"{tag}\": omitting unsupported Hysteria2 port-hopping settings"
        ));
    }
    if p.up_mbps.is_some() || p.down_mbps.is_some() {
        warnings.push(format!(
            "v2fly outbound \"{tag}\": omitting unsupported Hysteria2 bandwidth limits"
        ));
    }
    let mut server = Map::new();
    server.insert("address".to_owned(), Value::String(p.server.clone()));
    server.insert("port".to_owned(), Value::from(p.port));
    let mut s = Map::new();
    s.insert(
        "server".to_owned(),
        Value::Array(vec![Value::Object(server)]),
    );

    let mut ts = Map::new();
    ts.insert("password".to_owned(), Value::String(p.password.clone()));

    let mut st = Map::new();
    st.insert(
        "transport".to_owned(),
        Value::String("hysteria2".to_owned()),
    );
    st.insert("transportSettings".to_owned(), Value::Object(ts));
    stream::emit_security(&p.tls, &mut st, tag, warnings)?;
    if let Some(opt) = stream::emit_socket_settings(dial) {
        st.insert("socketSettings".to_owned(), Value::Object(opt));
    }
    Some(EmittedOutbound {
        protocol: "hysteria2",
        settings: Some(s),
        stream_settings: Some(st),
        mux: None,
    })
}
