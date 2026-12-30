//! Xray protocol `settings` parsers (v4 nested and v26 flat) and v26 flat emitters.

use serde_json::{Map, Value};

use crate::formats;
use crate::formats::xray::common;
use crate::formats::xray::stream::{self, ParsedStream};
use crate::ir::{
    DialOptions, HttpProxy, Hysteria2Proxy, IrProtocol, MasqueProxy, MultiplexOptions,
    NaiveNetwork, NaiveProxy, ShadowsocksProxy, Socks5Proxy, TlsOptions, TrojanProxy, UdpOverTcp,
    VlessProxy, VmessProxy, WireGuardPeer, WireGuardProxy,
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
        "vless" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Vless(Box::new(parse_vless(
                s, stream, mux, tag, warnings,
            )?))))
        }
        "vmess" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Vmess(Box::new(parse_vmess(
                s, stream, mux, tag, warnings,
            )?))))
        }
        "trojan" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Trojan(Box::new(parse_trojan(
                s, stream, mux, tag, warnings,
            )?))))
        }
        "shadowsocks" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Shadowsocks(parse_shadowsocks(
                s, mux, tag, warnings,
            )?)))
        }
        "socks" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Socks5(parse_socks(
                s, stream.tls, tag, warnings,
            )?)))
        }
        "http" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Http(parse_http(
                s, stream.tls, tag, warnings,
            )?)))
        }
        "hysteria" => {
            let s = require_settings(settings)?;
            parse_hysteria(s, stream).map(Some)
        }
        "wireguard" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::WireGuard(Box::new(parse_wireguard(s)?))))
        }
        "masque" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Masque(parse_masque(s, stream)?)))
        }
        "naive" => {
            let s = require_settings(settings)?;
            Ok(Some(IrProtocol::Naive(parse_naive(s, stream)?)))
        }
        other => {
            warnings.push(format!(
                "skipping outbound \"{tag}\": unsupported Xray protocol \"{other}\""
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

fn first_array_object<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<&'a Map<String, Value>>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let arr = value
        .as_array()
        .ok_or_else(|| FieldError::field(path, "expected array"))?;
    let Some(first) = arr.first() else {
        return Err(FieldError::field(path, "array must not be empty"));
    };
    if arr.len() > 1 {
        warnings.push(format!(
            "xray outbound \"{tag}\": only the first entry in {path} is imported"
        ));
    }
    first
        .as_object()
        .map(Some)
        .ok_or_else(|| FieldError::field(&format!("{path}.0"), "expected object"))
}

type MapPair<'a> = (&'a Map<String, Value>, &'a Map<String, Value>);

fn resolve_vnext_user<'a>(
    settings: &'a Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<MapPair<'a>, FieldError> {
    if let Some(vnext) = first_array_object(settings, "vnext", "settings.vnext", tag, warnings)? {
        let user = first_array_object(vnext, "users", "settings.vnext.0.users", tag, warnings)?
            .ok_or_else(|| {
                FieldError::field("settings.vnext.0.users", "missing required users array")
            })?;
        Ok((vnext, user))
    } else {
        Ok((settings, settings))
    }
}

fn resolve_server_entry<'a>(
    settings: &'a Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<&'a Map<String, Value>, FieldError> {
    Ok(
        first_array_object(settings, "servers", "settings.servers", tag, warnings)?
            .unwrap_or(settings),
    )
}

fn parse_vless(
    settings: &Map<String, Value>,
    stream: ParsedStream,
    mux: Option<MultiplexOptions>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<VlessProxy, FieldError> {
    let (host_obj, user_obj) = resolve_vnext_user(settings, tag, warnings)?;
    let server = helpers::required_str(host_obj, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(host_obj, "port", "settings.port")?;
    let uuid = helpers::required_str(user_obj, "id", "settings.id")?.to_owned();
    let flow =
        common::optional_non_empty_str(user_obj, "flow", "settings.flow")?.map(str::to_owned);
    let encryption = common::optional_non_empty_str(user_obj, "encryption", "settings.encryption")?
        .filter(|enc| *enc != "none")
        .map(str::to_owned);
    Ok(VlessProxy {
        server,
        port,
        uuid,
        flow,
        encryption,
        packet_encoding: None,
        client_version: None,
        transport: stream.transport,
        tls: stream.tls,
        multiplex: mux,
    })
}

fn parse_vmess(
    settings: &Map<String, Value>,
    stream: ParsedStream,
    mux: Option<MultiplexOptions>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<VmessProxy, FieldError> {
    let (host_obj, user_obj) = resolve_vnext_user(settings, tag, warnings)?;
    let server = helpers::required_str(host_obj, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(host_obj, "port", "settings.port")?;
    let uuid = helpers::required_str(user_obj, "id", "settings.id")?.to_owned();
    let alter_id = helpers::optional_u32(user_obj, "alterId", "settings.alterId")?.unwrap_or(0);
    let cipher = common::optional_non_empty_str(user_obj, "security", "settings.security")?
        .unwrap_or("auto")
        .to_owned();
    let experiments =
        common::optional_non_empty_str(user_obj, "experiments", "settings.experiments")?;
    let authenticated_length = experiments
        .filter(|exp| exp.contains("AuthenticatedLength"))
        .map(|_| true);
    Ok(VmessProxy {
        server,
        port,
        uuid,
        alter_id,
        cipher,
        global_padding: None,
        authenticated_length,
        packet_encoding: None,
        transport: stream.transport,
        tls: stream.tls,
        multiplex: mux,
    })
}

fn parse_trojan(
    settings: &Map<String, Value>,
    stream: ParsedStream,
    mux: Option<MultiplexOptions>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<TrojanProxy, FieldError> {
    let entry = resolve_server_entry(settings, tag, warnings)?;
    let server = helpers::required_str(entry, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(entry, "port", "settings.port")?;
    let password = helpers::required_str(entry, "password", "settings.password")?.to_owned();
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
    settings: &Map<String, Value>,
    mux: Option<MultiplexOptions>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<ShadowsocksProxy, FieldError> {
    let entry = resolve_server_entry(settings, tag, warnings)?;
    let server = helpers::required_str(entry, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(entry, "port", "settings.port")?;
    let cipher = helpers::required_str(entry, "method", "settings.method")?.to_owned();
    let password = helpers::required_str(entry, "password", "settings.password")?.to_owned();
    let uot_enabled = helpers::optional_bool(entry, "uot", "settings.uot")?.unwrap_or(false);
    let uot_version = helpers::optional_u32(entry, "uotVersion", "settings.uotVersion")?
        .or(helpers::optional_u32(
            entry,
            "UoTVersion",
            "settings.UoTVersion",
        )?)
        .map(|v| {
            u8::try_from(v).map_err(|_| FieldError::field("settings.uotVersion", "expected u8"))
        })
        .transpose()?;
    let udp_over_tcp = uot_enabled.then_some(UdpOverTcp {
        version: uot_version,
    });
    Ok(ShadowsocksProxy {
        server: Some(server),
        port: Some(port),
        cipher,
        password,
        plugin: None,
        udp_over_tcp,
        multiplex: mux,
    })
}

fn parse_user_pass(
    entry: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<(Option<String>, Option<String>), FieldError> {
    if let Some(user_obj) = first_array_object(entry, "users", "settings.users", tag, warnings)? {
        let user = common::optional_non_empty_str(user_obj, "user", "settings.users.0.user")?
            .map(str::to_owned);
        let pass = common::optional_non_empty_str(user_obj, "pass", "settings.users.0.pass")?
            .map(str::to_owned);
        Ok((user, pass))
    } else {
        let user =
            common::optional_non_empty_str(entry, "user", "settings.user")?.map(str::to_owned);
        let pass =
            common::optional_non_empty_str(entry, "pass", "settings.pass")?.map(str::to_owned);
        Ok((user, pass))
    }
}

fn parse_socks(
    settings: &Map<String, Value>,
    tls: Option<TlsOptions>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Socks5Proxy, FieldError> {
    let entry = resolve_server_entry(settings, tag, warnings)?;
    let server = helpers::required_str(entry, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(entry, "port", "settings.port")?;
    let (username, password) = parse_user_pass(entry, tag, warnings)?;
    Ok(Socks5Proxy {
        server,
        port,
        username,
        password,
        tls,
    })
}

fn parse_http(
    settings: &Map<String, Value>,
    tls: Option<TlsOptions>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<HttpProxy, FieldError> {
    let entry = resolve_server_entry(settings, tag, warnings)?;
    let server = helpers::required_str(entry, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(entry, "port", "settings.port")?;
    let (username, password) = parse_user_pass(entry, tag, warnings)?;
    Ok(HttpProxy {
        server,
        port,
        username,
        password,
        tls,
    })
}

fn parse_hysteria(
    settings: &Map<String, Value>,
    stream: ParsedStream,
) -> Result<IrProtocol, FieldError> {
    let settings_ver = helpers::optional_u32(settings, "version", "settings.version")?;
    let version = stream.hysteria_version.or(settings_ver).unwrap_or(2);
    if version != 2 {
        return Err(FieldError::field(
            "settings.version",
            format!("unsupported Xray hysteria version {version} (expected 2)"),
        ));
    }
    let server = helpers::required_str(settings, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(settings, "port", "settings.port")?;
    let password = stream
        .hysteria_auth
        .or_else(|| {
            settings
                .get("auth")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .ok_or_else(|| FieldError::field("streamSettings.hysteriaSettings.auth", "missing auth"))?;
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
    Ok(IrProtocol::Hysteria2(Hysteria2Proxy {
        server,
        port,
        server_ports: Vec::new(),
        hop_interval: None,
        up_mbps: None,
        down_mbps: None,
        password,
        obfs_salamander_password: stream.salamander_password,
        tls,
    }))
}

fn parse_wireguard(settings: &Map<String, Value>) -> Result<WireGuardProxy, FieldError> {
    let private_key =
        helpers::required_str(settings, "secretKey", "settings.secretKey")?.to_owned();
    let address_cidr = helpers::optional_string_array(settings, "address", "settings.address")?
        .unwrap_or_default();
    let mtu = helpers::optional_u32(settings, "mtu", "settings.mtu")?;
    let default_reserved = common::parse_byte_array(settings, "reserved", "settings.reserved")?;
    let default_keepalive =
        common::parse_optional_u16(settings, "keepAlive", "settings.keepAlive")?;

    let peers_val = settings
        .get("peers")
        .and_then(Value::as_array)
        .ok_or_else(|| FieldError::field("settings.peers", "missing required peers array"))?;
    let mut peers = Vec::with_capacity(peers_val.len());
    for (idx, item) in peers_val.iter().enumerate() {
        let path = format!("settings.peers.{idx}");
        let peer_obj = item
            .as_object()
            .ok_or_else(|| FieldError::field(&path, "expected object"))?;
        let public_key =
            helpers::required_str(peer_obj, "publicKey", &format!("{path}.publicKey"))?.to_owned();
        let preshared_key = common::optional_non_empty_str(
            peer_obj,
            "preSharedKey",
            &format!("{path}.preSharedKey"),
        )?
        .map(str::to_owned);
        let allowed_ips =
            helpers::optional_string_array(peer_obj, "allowedIPs", &format!("{path}.allowedIPs"))?
                .unwrap_or_default();
        let (server, port) = match common::optional_non_empty_str(
            peer_obj,
            "endpoint",
            &format!("{path}.endpoint"),
        )? {
            Some(ep) => common::parse_endpoint(ep, &format!("{path}.endpoint"))?,
            None => (None, None),
        };
        let keepalive =
            common::parse_optional_u16(peer_obj, "keepAlive", &format!("{path}.keepAlive"))?
                .or(default_keepalive);
        let reserved = common::parse_byte_array(peer_obj, "reserved", &format!("{path}.reserved"))?
            .or_else(|| default_reserved.clone());
        peers.push(WireGuardPeer {
            server,
            port,
            public_key,
            preshared_key,
            allowed_ips,
            persistent_keepalive_interval: keepalive,
            reserved,
        });
    }

    Ok(WireGuardProxy {
        address_cidr,
        private_key,
        mtu,
        peers,
        awg: None,
    })
}

fn parse_masque(
    settings: &Map<String, Value>,
    stream: ParsedStream,
) -> Result<MasqueProxy, FieldError> {
    if stream.explicit_no_security {
        return Err(FieldError::field(
            "streamSettings.security",
            "masque requires TLS security",
        ));
    }
    let server = helpers::required_str(settings, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(settings, "port", "settings.port")?;
    let private_key =
        common::optional_non_empty_str(settings, "privateKey", "settings.privateKey")?
            .map(str::to_owned)
            .or(stream.masque.private_key)
            .ok_or_else(|| {
                FieldError::field("masqueSettings.warp.privateKey", "missing privateKey")
            })?;
    let public_key = common::optional_non_empty_str(settings, "publicKey", "settings.publicKey")?
        .map(str::to_owned)
        .or(stream.masque.public_key);
    let ipv4 = common::optional_non_empty_str(settings, "ipv4", "settings.ipv4")?
        .map(str::to_owned)
        .or(stream.masque.ipv4);
    let ipv6 = common::optional_non_empty_str(settings, "ipv6", "settings.ipv6")?
        .map(str::to_owned)
        .or(stream.masque.ipv6);
    let uri = common::optional_non_empty_str(settings, "uri", "settings.uri")?
        .map(str::to_owned)
        .or(stream.masque.uri);
    let mtu = helpers::optional_u32(settings, "mtu", "settings.mtu")?.or(stream.masque.mtu);
    let server_name = stream
        .tls
        .as_ref()
        .and_then(|t| t.server_name.clone())
        .or(stream.masque.host);
    let insecure = stream.tls.as_ref().is_some_and(|t| t.insecure);
    let network = stream.masque.network.or_else(|| {
        stream.tls.as_ref().and_then(|t| {
            t.alpn
                .iter()
                .find(|a| matches!(a.as_str(), "h3" | "h2"))
                .cloned()
        })
    });

    Ok(MasqueProxy {
        server,
        port,
        private_key,
        public_key,
        ipv4,
        ipv6,
        uri,
        server_name,
        mtu,
        insecure,
        network,
    })
}

fn parse_naive(
    settings: &Map<String, Value>,
    stream: ParsedStream,
) -> Result<NaiveProxy, FieldError> {
    if stream.explicit_no_security {
        return Err(FieldError::field(
            "streamSettings.security",
            "naive requires TLS security",
        ));
    }
    let server = helpers::required_str(settings, "address", "settings.address")?.to_owned();
    let port = helpers::required_u16_port(settings, "port", "settings.port")?;
    let username = common::optional_non_empty_str(settings, "user", "settings.user")?
        .or(common::optional_non_empty_str(
            settings,
            "username",
            "settings.username",
        )?)
        .map(str::to_owned);
    let password = common::optional_non_empty_str(settings, "pass", "settings.pass")?
        .or(common::optional_non_empty_str(
            settings,
            "password",
            "settings.password",
        )?)
        .map(str::to_owned);
    let quic = helpers::optional_bool(settings, "quic", "settings.quic")?.unwrap_or(false);
    let network = if quic {
        NaiveNetwork::Quic
    } else {
        NaiveNetwork::Https
    };
    let insecure_concurrency = helpers::optional_u32(
        settings,
        "insecureConcurrency",
        "settings.insecureConcurrency",
    )?;
    let stream_receive_window =
        common::optional_range_or_int(settings, "receiveWindow", "settings.receiveWindow")?;
    let extra_headers = match helpers::optional_object(settings, "headers", "settings.headers")? {
        Some(map) => formats::parse_naive_header_map(map, "settings.headers")?,
        None => Vec::new(),
    };
    let mut tls = stream.tls.unwrap_or_else(|| TlsOptions {
        enabled: true,
        ..TlsOptions::default()
    });
    if tls.server_name.is_none() {
        tls.server_name =
            common::optional_non_empty_str(settings, "serverName", "settings.serverName")?
                .map(str::to_owned);
    }
    if let Some((path, reason)) = formats::check_naive_tls_constraints(&tls, false) {
        return Err(FieldError::field(path, reason));
    }

    Ok(NaiveProxy {
        server,
        port,
        username,
        password,
        network,
        insecure_concurrency,
        extra_headers,
        udp_over_tcp: None,
        quic_congestion_control: None,
        stream_receive_window,
        quic_session_receive_window: None,
        idle_timeout_secs: None,
        tunnel_timeout_secs: None,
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
        IrProtocol::Vless(p) => emit_vless(p, dial, tag, warnings),
        IrProtocol::Vmess(p) => emit_vmess(p, dial, tag, warnings),
        IrProtocol::Trojan(p) => emit_trojan(p, dial, tag, warnings),
        IrProtocol::Shadowsocks(p) => emit_shadowsocks(p, dial, tag, warnings),
        IrProtocol::Socks5(p) => emit_socks(p, dial, tag, warnings),
        IrProtocol::Http(p) => emit_http(p, dial, tag, warnings),
        IrProtocol::Hysteria2(p) => emit_hysteria2(p, dial, tag, warnings),
        IrProtocol::WireGuard(p) => emit_wireguard(p, dial, tag, warnings),
        IrProtocol::Masque(p) => emit_masque(p, dial, tag, warnings),
        IrProtocol::Naive(_) => {
            warnings.push(format!(
                "skipping outbound \"{tag}\": official upstream Xray-core does not support NaiveProxy"
            ));
            None
        }
        other => {
            warnings.push(format!(
                "skipping outbound \"{tag}\": protocol \"{}\" is unsupported in Xray",
                other.protocol_name()
            ));
            None
        }
    }
}

fn emit_direct(dial: &DialOptions) -> EmittedOutbound {
    let mut settings = Map::new();
    if let Some(strategy) = dial.ip_version {
        settings.insert(
            "domainStrategy".to_owned(),
            Value::String(common::emit_ip_strategy(strategy).to_owned()),
        );
    }
    let stream_settings = stream::emit_sockopt(dial)
        .map(|mut opt| {
            opt.remove("domainStrategy");
            opt
        })
        .filter(|opt| !opt.is_empty())
        .map(|opt| {
            let mut s = Map::new();
            s.insert("sockopt".to_owned(), Value::Object(opt));
            s
        });
    EmittedOutbound {
        protocol: "freedom",
        settings: (!settings.is_empty()).then_some(settings),
        stream_settings,
        mux: None,
    }
}

fn emit_vless(
    p: &VlessProxy,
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
    s.insert("id".to_owned(), Value::String(p.uuid.clone()));
    common::insert_str(&mut s, "flow", p.flow.as_deref());
    s.insert(
        "encryption".to_owned(),
        Value::String(
            p.encryption
                .as_deref()
                .filter(|e| !e.is_empty())
                .unwrap_or("none")
                .to_owned(),
        ),
    );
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

fn emit_vmess(
    p: &VmessProxy,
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
    s.insert("id".to_owned(), Value::String(p.uuid.clone()));
    if p.alter_id != 0 {
        s.insert("alterId".to_owned(), Value::from(p.alter_id));
    }
    s.insert("security".to_owned(), Value::String(p.cipher.clone()));
    if p.authenticated_length == Some(true) {
        s.insert(
            "experiments".to_owned(),
            Value::String("AuthenticatedLength".to_owned()),
        );
    }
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

fn emit_shadowsocks(
    p: &ShadowsocksProxy,
    dial: &DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<EmittedOutbound> {
    let (Some(server), Some(port)) = (p.server.as_deref(), p.port) else {
        warnings.push(format!(
            "skipping outbound \"{tag}\": Shadowsocks without server/port is unsupported in Xray"
        ));
        return None;
    };
    if p.plugin.is_some() {
        warnings.push(format!(
            "skipping outbound \"{tag}\": Shadowsocks SIP003 plugins are unsupported in Xray"
        ));
        return None;
    }
    let mut s = Map::new();
    s.insert("address".to_owned(), Value::String(server.to_owned()));
    s.insert("port".to_owned(), Value::from(port));
    s.insert("method".to_owned(), Value::String(p.cipher.clone()));
    s.insert("password".to_owned(), Value::String(p.password.clone()));
    if let Some(uot) = p.udp_over_tcp {
        s.insert("uot".to_owned(), Value::Bool(true));
        if let Some(ver) = uot.version {
            s.insert("uotVersion".to_owned(), Value::from(ver));
        }
    }
    let stream_settings = stream::emit_sockopt(dial).map(|opt| {
        let mut st = Map::new();
        st.insert("sockopt".to_owned(), Value::Object(opt));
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
    if p.tls.reality.is_some() {
        warnings.push(format!(
            "skipping outbound \"{tag}\": Hysteria2 cannot use REALITY security in Xray"
        ));
        return None;
    }
    if !p.server_ports.is_empty() || p.hop_interval.is_some() {
        warnings.push(format!(
            "xray outbound \"{tag}\": omitting unsupported Hysteria2 port-hopping settings"
        ));
    }
    if p.up_mbps.is_some() || p.down_mbps.is_some() {
        warnings.push(format!(
            "xray outbound \"{tag}\": omitting unsupported Hysteria2 bandwidth limits"
        ));
    }
    let mut s = Map::new();
    s.insert("version".to_owned(), Value::from(2_u32));
    s.insert("address".to_owned(), Value::String(p.server.clone()));
    s.insert("port".to_owned(), Value::from(p.port));

    let mut st = Map::new();
    st.insert("method".to_owned(), Value::String("hysteria".to_owned()));
    stream::emit_security(&p.tls, &mut st, tag, warnings)?;
    let mut hy = Map::new();
    hy.insert("version".to_owned(), Value::from(2_u32));
    hy.insert("auth".to_owned(), Value::String(p.password.clone()));
    st.insert("hysteriaSettings".to_owned(), Value::Object(hy));
    if let Some(obfs_pw) = p.obfs_salamander_password.as_deref() {
        let mut mask_settings = Map::new();
        mask_settings.insert("password".to_owned(), Value::String(obfs_pw.to_owned()));
        let mut entry = Map::new();
        entry.insert("type".to_owned(), Value::String("salamander".to_owned()));
        entry.insert("settings".to_owned(), Value::Object(mask_settings));
        let mut fm = Map::new();
        fm.insert("udp".to_owned(), Value::Array(vec![Value::Object(entry)]));
        st.insert("finalmask".to_owned(), Value::Object(fm));
    }
    if let Some(opt) = stream::emit_sockopt(dial) {
        st.insert("sockopt".to_owned(), Value::Object(opt));
    }
    Some(EmittedOutbound {
        protocol: "hysteria",
        settings: Some(s),
        stream_settings: Some(st),
        mux: None,
    })
}

fn emit_wireguard(
    p: &WireGuardProxy,
    dial: &DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<EmittedOutbound> {
    if p.awg.is_some() {
        warnings.push(format!(
            "skipping outbound \"{tag}\": AmneziaWG extensions are unsupported in Xray"
        ));
        return None;
    }
    if p.peers.is_empty() {
        warnings.push(format!(
            "skipping outbound \"{tag}\": WireGuard outbound has no peers"
        ));
        return None;
    }
    let mut s = Map::new();
    s.insert("secretKey".to_owned(), Value::String(p.private_key.clone()));
    common::insert_string_vec(&mut s, "address", &p.address_cidr);
    common::insert_u32(&mut s, "mtu", p.mtu);

    let first_reserved = p.peers.first().and_then(|peer| peer.reserved.as_deref());
    if let Some(res) = first_reserved {
        if p.peers
            .iter()
            .any(|peer| peer.reserved.as_deref() != Some(res))
        {
            warnings.push(format!(
                "xray outbound \"{tag}\": using first peer reserved bytes for all WireGuard peers"
            ));
        }
        s.insert(
            "reserved".to_owned(),
            Value::Array(res.iter().map(|b| Value::from(*b)).collect()),
        );
    }

    let mut peers = Vec::with_capacity(p.peers.len());
    for peer in &p.peers {
        let mut obj = Map::new();
        obj.insert(
            "publicKey".to_owned(),
            Value::String(peer.public_key.clone()),
        );
        common::insert_str(&mut obj, "preSharedKey", peer.preshared_key.as_deref());
        common::insert_string_vec(&mut obj, "allowedIPs", &peer.allowed_ips);
        if let (Some(host), Some(port)) = (peer.server.as_deref(), peer.port) {
            obj.insert(
                "endpoint".to_owned(),
                Value::String(common::format_endpoint(host, port)),
            );
        }
        common::insert_u16(&mut obj, "keepAlive", peer.persistent_keepalive_interval);
        peers.push(Value::Object(obj));
    }
    s.insert("peers".to_owned(), Value::Array(peers));

    let stream_settings = stream::emit_sockopt(dial).map(|opt| {
        let mut st = Map::new();
        st.insert("sockopt".to_owned(), Value::Object(opt));
        st
    });
    Some(EmittedOutbound {
        protocol: "wireguard",
        settings: Some(s),
        stream_settings,
        mux: None,
    })
}

fn emit_masque(
    p: &MasqueProxy,
    dial: &DialOptions,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Option<EmittedOutbound> {
    let mut s = Map::new();
    s.insert("address".to_owned(), Value::String(p.server.clone()));
    s.insert("port".to_owned(), Value::from(p.port));

    let mut ms = Map::new();
    common::insert_str(&mut ms, "host", p.server_name.as_deref());
    common::insert_str(&mut ms, "uri", p.uri.as_deref());
    common::insert_u32(&mut ms, "mtu", p.mtu);
    common::insert_str(&mut ms, "network", p.network.as_deref());

    let mut warp = Map::new();
    warp.insert(
        "privateKey".to_owned(),
        Value::String(p.private_key.clone()),
    );
    common::insert_str(&mut warp, "publicKey", p.public_key.as_deref());
    let mut addrs = Vec::new();
    if let Some(v4) = p.ipv4.as_deref() {
        addrs.push(v4.to_owned());
    }
    if let Some(v6) = p.ipv6.as_deref() {
        addrs.push(v6.to_owned());
    }
    common::insert_string_vec(&mut warp, "address", &addrs);
    ms.insert("warp".to_owned(), Value::Object(warp));

    let mut st = Map::new();
    st.insert("method".to_owned(), Value::String("masque".to_owned()));
    let alpn = match p.network.as_deref() {
        Some("h3") => vec!["h3".to_owned()],
        Some("h2") => vec!["h2".to_owned()],
        _ => Vec::new(),
    };
    let tls = TlsOptions {
        enabled: true,
        server_name: p.server_name.clone(),
        insecure: p.insecure,
        alpn,
        ..TlsOptions::default()
    };
    stream::emit_security(&tls, &mut st, tag, warnings)?;
    st.insert("masqueSettings".to_owned(), Value::Object(ms));
    if let Some(opt) = stream::emit_sockopt(dial) {
        st.insert("sockopt".to_owned(), Value::Object(opt));
    }

    Some(EmittedOutbound {
        protocol: "masque",
        settings: Some(s),
        stream_settings: Some(st),
        mux: None,
    })
}
