//! Clash parsers for `anytls`, `direct`, `reject`, `http`, `socks5`, `ssh`, `snell`, `tailscale`, and `openvpn`.

use serde_json::{Map, Value};

use super::super::common;
use crate::ir::{
    self, AnyTlsProxy, HttpProxy, IrNode, IrProtocol, OpenVpnControlWrap, OpenVpnControlWrapType,
    OpenVpnProxy, SnellProxy, Socks5Proxy, SshProxy, TailscaleProxy,
};
use crate::wire::helpers::{self, FieldError};

const OPENVPN_DEFAULT_PORT: u16 = 1194;
const OPENVPN_PROTOS: &[&str] = &["udp", "tcp"];
const SNELL_OBFS_MODES: &[&str] = &["http", "tls", "none"];

fn node_with_dial(proxy: &Map<String, Value>, protocol: IrProtocol) -> Result<IrNode, FieldError> {
    let name = helpers::required_str(proxy, "name", "name")?;
    let dial = common::parse_dial(proxy)?;
    Ok(IrNode {
        tag: name.to_owned(),
        protocol,
        dial,
        auxiliary: false,
    })
}

fn required_endpoint(proxy: &Map<String, Value>) -> Result<(String, u16), FieldError> {
    let server = helpers::required_str(proxy, "server", "server")?;
    let port = helpers::required_u16_port(proxy, "port", "port")?;
    Ok((server.to_owned(), port))
}

pub(super) fn parse_direct(proxy: &Map<String, Value>) -> Result<IrNode, FieldError> {
    node_with_dial(proxy, IrProtocol::Direct)
}

pub(super) fn parse_reject(proxy: &Map<String, Value>) -> Result<IrNode, FieldError> {
    node_with_dial(proxy, IrProtocol::Block)
}

pub(super) fn parse_anytls(
    proxy: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<IrNode, FieldError> {
    let (server, port) = required_endpoint(proxy)?;
    let password = helpers::required_str(proxy, "password", "password")?;
    let tls_opts = common::parse_tls_fields(proxy, true, tag, warnings)?;
    let idle_session_check_interval = common::optional_duration_secs(
        proxy,
        "idle-session-check-interval",
        "idle-session-check-interval",
        false,
    )?;
    let idle_session_timeout = common::optional_duration_secs(
        proxy,
        "idle-session-timeout",
        "idle-session-timeout",
        false,
    )?;
    let min_idle_session = helpers::optional_u32(proxy, "min-idle-session", "min-idle-session")?;

    node_with_dial(
        proxy,
        IrProtocol::AnyTls(AnyTlsProxy {
            server,
            port,
            password: password.to_owned(),
            idle_session_check_interval,
            idle_session_timeout,
            min_idle_session,
            tls: tls_opts,
        }),
    )
}

pub(super) fn parse_http(
    proxy: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<IrNode, FieldError> {
    let (server, port) = required_endpoint(proxy)?;
    let username = helpers::optional_str(proxy, "username", "username")?.map(str::to_owned);
    let password = helpers::optional_str(proxy, "password", "password")?.map(str::to_owned);
    let tls_enabled = helpers::optional_bool(proxy, "tls", "tls")? == Some(true);
    let parsed_tls = common::parse_tls_fields(proxy, tls_enabled, tag, warnings)?;
    let tls_opts = tls_enabled.then_some(parsed_tls);

    node_with_dial(
        proxy,
        IrProtocol::Http(HttpProxy {
            server,
            port,
            username,
            password,
            tls: tls_opts,
        }),
    )
}

pub(super) fn parse_socks5(
    proxy: &Map<String, Value>,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<IrNode, FieldError> {
    let (server, port) = required_endpoint(proxy)?;
    let username = helpers::optional_str(proxy, "username", "username")?.map(str::to_owned);
    let password = helpers::optional_str(proxy, "password", "password")?.map(str::to_owned);
    let tls_enabled = helpers::optional_bool(proxy, "tls", "tls")? == Some(true);
    let parsed_tls = common::parse_tls_fields(proxy, tls_enabled, tag, warnings)?;
    let tls_opts = tls_enabled.then_some(parsed_tls);

    node_with_dial(
        proxy,
        IrProtocol::Socks5(Socks5Proxy {
            server,
            port,
            username,
            password,
            tls: tls_opts,
        }),
    )
}

pub(super) fn parse_ssh(proxy: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let (server, port) = required_endpoint(proxy)?;
    let username = helpers::required_str(proxy, "username", "username")?;
    let password = helpers::optional_str(proxy, "password", "password")?.map(str::to_owned);
    let private_key =
        helpers::optional_str(proxy, "private-key", "private-key")?.map(str::to_owned);
    let private_key_passphrase =
        helpers::optional_str(proxy, "private-key-passphrase", "private-key-passphrase")?
            .map(str::to_owned);
    let host_key =
        helpers::optional_string_array(proxy, "host-key", "host-key")?.unwrap_or_default();
    let host_key_algorithms =
        helpers::optional_string_array(proxy, "host-key-algorithms", "host-key-algorithms")?
            .unwrap_or_default();

    node_with_dial(
        proxy,
        IrProtocol::Ssh(SshProxy {
            server,
            port,
            username: username.to_owned(),
            password,
            private_key,
            private_key_passphrase,
            host_key,
            host_key_algorithms,
        }),
    )
}

pub(super) fn parse_snell(proxy: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let (server, port) = required_endpoint(proxy)?;
    let psk = helpers::required_str(proxy, "psk", "psk")?;
    let version = common::coerce_optional_u8(proxy, "version", "version")?.unwrap_or(1);
    if version != 4 {
        return Err(FieldError::new(format!(
            "unsupported Snell version {version} (only version 4 is supported)"
        )));
    }
    let reuse = helpers::optional_bool(proxy, "reuse", "reuse")?;

    let mut obfs_mode = None;
    let mut obfs_host = None;
    let mut obfs_password = None;
    let mut obfs_version = None;
    if let Some(obfs) = helpers::optional_object(proxy, "obfs-opts", "obfs-opts")? {
        let mode = common::optional_enum_str(obfs, "mode", "obfs-opts.mode", SNELL_OBFS_MODES)?;
        let host = helpers::optional_str(obfs, "host", "obfs-opts.host")?;
        obfs_password =
            helpers::optional_str(obfs, "password", "obfs-opts.password")?.map(str::to_owned);
        obfs_version = common::coerce_optional_u8(obfs, "version", "obfs-opts.version")?;
        if let Some(mode_name @ ("http" | "tls")) = mode {
            obfs_mode = Some(mode_name.to_owned());
            obfs_host = host.map(str::to_owned);
        }
    }

    node_with_dial(
        proxy,
        IrProtocol::Snell(SnellProxy {
            server,
            port,
            version,
            psk: psk.to_owned(),
            reuse,
            obfs_mode,
            obfs_host,
            obfs_password,
            obfs_version,
        }),
    )
}

pub(super) fn parse_tailscale(proxy: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let protocol = IrProtocol::Tailscale(TailscaleProxy {
        auth_key: helpers::optional_str(proxy, "auth-key", "auth-key")?.map(str::to_owned),
        control_url: helpers::optional_str(proxy, "control-url", "control-url")?.map(str::to_owned),
        state_directory: helpers::optional_str(proxy, "state-dir", "state-dir")?.map(str::to_owned),
        ephemeral: helpers::optional_bool(proxy, "ephemeral", "ephemeral")?,
        hostname: helpers::optional_str(proxy, "hostname", "hostname")?.map(str::to_owned),
        accept_routes: helpers::optional_bool(proxy, "accept-routes", "accept-routes")?,
        exit_node: helpers::optional_str(proxy, "exit-node", "exit-node")?.map(str::to_owned),
        exit_node_allow_lan_access: helpers::optional_bool(
            proxy,
            "exit-node-allow-lan-access",
            "exit-node-allow-lan-access",
        )?,
    });
    node_with_dial(proxy, protocol)
}

fn parse_openvpn_control_wrap(
    proxy: &Map<String, Value>,
) -> Result<Option<OpenVpnControlWrap>, FieldError> {
    let tls_auth = helpers::optional_str(proxy, "tls-auth", "tls-auth")?;
    let tls_crypt = helpers::optional_str(proxy, "tls-crypt", "tls-crypt")?;
    let tls_crypt_v2 = helpers::optional_str(proxy, "tls-crypt-v2", "tls-crypt-v2")?;
    let key_direction = helpers::optional_str(proxy, "key-direction", "key-direction")?;

    if let Some(key) = tls_crypt_v2 {
        return Ok(Some(OpenVpnControlWrap {
            wrap_type: OpenVpnControlWrapType::TlsCryptV2,
            key_pem: ir::split_pem_lines(key),
            direction: None,
        }));
    }
    if let Some(key) = tls_crypt {
        return Ok(Some(OpenVpnControlWrap {
            wrap_type: OpenVpnControlWrapType::TlsCrypt,
            key_pem: ir::split_pem_lines(key),
            direction: None,
        }));
    }
    if let Some(key) = tls_auth {
        let direction = key_direction
            .filter(|dir| matches!(*dir, "server" | "client"))
            .map(str::to_owned);
        return Ok(Some(OpenVpnControlWrap {
            wrap_type: OpenVpnControlWrapType::TlsAuth,
            key_pem: ir::split_pem_lines(key),
            direction,
        }));
    }
    Ok(None)
}

pub(super) fn parse_openvpn(proxy: &Map<String, Value>) -> Result<IrNode, FieldError> {
    let server = helpers::required_str(proxy, "server", "server")?.to_owned();
    let port = helpers::optional_u16_port(proxy, "port", "port")?.unwrap_or(OPENVPN_DEFAULT_PORT);
    let dev = helpers::optional_str(proxy, "dev", "dev")?;
    if let Some(device) = dev
        && device != "tun"
    {
        return Err(FieldError::new(format!(
            "unsupported OpenVPN device \"{device}\" (only \"tun\" is supported)"
        )));
    }
    let proto =
        common::optional_enum_str(proxy, "proto", "proto", OPENVPN_PROTOS)?.map(str::to_owned);
    let ca_pem = helpers::optional_str(proxy, "ca", "ca")?.map_or_default(ir::split_pem_lines);
    let client_certificate_pem =
        helpers::optional_str(proxy, "cert", "cert")?.map_or_default(ir::split_pem_lines);
    let client_key_pem =
        helpers::optional_str(proxy, "key", "key")?.map_or_default(ir::split_pem_lines);
    let control_wrap = parse_openvpn_control_wrap(proxy)?;
    let data_ciphers =
        helpers::optional_string_array(proxy, "data-ciphers", "data-ciphers")?.unwrap_or_default();
    let fallback = helpers::optional_str(proxy, "data-ciphers-fallback", "data-ciphers-fallback")?;
    let cipher = helpers::optional_str(proxy, "cipher", "cipher")?;

    let protocol = IrProtocol::OpenVpn(Box::new(OpenVpnProxy {
        server,
        port,
        dev: dev.map(str::to_owned),
        proto,
        username: helpers::optional_str(proxy, "username", "username")?.map(str::to_owned),
        password: helpers::optional_str(proxy, "password", "password")?.map(str::to_owned),
        ca_pem,
        client_certificate_pem,
        client_key_pem,
        control_wrap,
        data_ciphers,
        data_ciphers_fallback: fallback.or(cipher).map(str::to_owned),
        auth: helpers::optional_str(proxy, "auth", "auth")?.map(str::to_owned),
        compression_lzo: helpers::optional_str(proxy, "comp-lzo", "comp-lzo")?.map(str::to_owned),
        mtu: helpers::optional_u32(proxy, "mtu", "mtu")?,
        ping_interval: common::optional_duration_secs(proxy, "ping", "ping", true)?,
        ping_restart: common::optional_duration_secs(proxy, "ping-restart", "ping-restart", true)?,
        handshake_window: common::optional_duration_secs(
            proxy,
            "handshake-timeout",
            "handshake-timeout",
            true,
        )?,
    }));
    node_with_dial(proxy, protocol)
}
