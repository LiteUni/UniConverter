//! Strongly typed protocol definitions for all supported proxy outbounds and endpoints.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use crate::ir::mux::MultiplexOptions;
use crate::ir::tls::TlsOptions;
use crate::ir::transport::{RangeOrInt, Transport};

/// Inclusive UDP/TCP port range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    /// Starting port number (inclusive).
    pub start: u16,
    /// Ending port number (inclusive).
    pub end: u16,
}

impl PortRange {
    /// Formats the range with a colon separator (`start:end`), as expected by sing-box.
    #[must_use]
    pub fn format_colon(self) -> String {
        format!("{}:{}", self.start, self.end)
    }

    /// Formats the range with a dash separator (`start-end`), collapsing single ports.
    #[must_use]
    pub fn format_dash(self) -> String {
        if self.start == self.end {
            self.start.to_string()
        } else {
            format!("{}-{}", self.start, self.end)
        }
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_dash())
    }
}

/// HTTP/HTTPS outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Optional proxy authentication username.
    pub username: Option<String>,
    /// Optional proxy authentication password.
    pub password: Option<String>,
    /// Optional TLS layer wrapping the HTTP proxy connection.
    pub tls: Option<TlsOptions>,
}

/// SOCKS5 outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Proxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Optional proxy authentication username.
    pub username: Option<String>,
    /// Optional proxy authentication password.
    pub password: Option<String>,
    /// Optional TLS layer wrapping the SOCKS5 connection.
    pub tls: Option<TlsOptions>,
}

/// Structured SIP003 plugin settings for Shadowsocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sip003Plugin {
    /// Canonical plugin name (for example `"obfs-local"` or `"v2ray-plugin"`).
    pub name: String,
    /// Plugin mode (`"http"`, `"tls"`, `"websocket"`).
    pub mode: Option<String>,
    /// Host header or SNI parameter.
    pub host: Option<String>,
    /// Request path parameter (`v2ray-plugin`).
    pub path: Option<String>,
    /// TLS enable flag (`v2ray-plugin`).
    pub tls: Option<bool>,
    /// Multiplex enable flag (`v2ray-plugin`).
    pub mux: Option<bool>,
    /// Additional key/value options preserved verbatim from SIP003 option strings.
    pub extra: BTreeMap<String, String>,
}

/// Shadowsocks UDP-over-TCP framing configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpOverTcp {
    /// Optional protocol version (`1` or `2`).
    pub version: Option<u8>,
}

/// Shadowsocks outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowsocksProxy {
    /// Server hostname or IP address; `None` when chained through a ShadowTLS detour node.
    pub server: Option<String>,
    /// Server port number; `None` when chained through a ShadowTLS detour node.
    pub port: Option<u16>,
    /// Encryption cipher method name.
    pub cipher: String,
    /// Shared secret password or base64 key.
    pub password: String,
    /// Optional SIP003 transport plugin.
    pub plugin: Option<Sip003Plugin>,
    /// Optional UDP-over-TCP framing settings.
    pub udp_over_tcp: Option<UdpOverTcp>,
    /// Optional multiplexing settings.
    pub multiplex: Option<MultiplexOptions>,
}

/// ShadowTLS outer tunnel node settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowTlsProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// ShadowTLS protocol version (`1`, `2`, or `3`).
    pub version: u8,
    /// Optional authentication password (required for versions 2 and 3).
    pub password: Option<String>,
    /// TLS handshake settings.
    pub tls: TlsOptions,
}

/// VMess outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmessProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Client UUID.
    pub uuid: String,
    /// Legacy alter ID (`0` for AEAD VMess).
    pub alter_id: u32,
    /// Payload cipher (for example `"auto"`, `"aes-128-gcm"`, `"chacha20-poly1305"`).
    pub cipher: String,
    /// Optional global padding flag.
    pub global_padding: Option<bool>,
    /// Optional authenticated length flag.
    pub authenticated_length: Option<bool>,
    /// Optional UDP packet encoding (`"packetaddr"` or `"xudp"`).
    pub packet_encoding: Option<String>,
    /// Optional transport layer configuration.
    pub transport: Option<Transport>,
    /// Optional TLS configuration.
    pub tls: Option<TlsOptions>,
    /// Optional multiplexing settings.
    pub multiplex: Option<MultiplexOptions>,
}

/// VLESS outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Client UUID.
    pub uuid: String,
    /// Optional flow control identifier (such as `"xtls-rprx-vision"`).
    pub flow: Option<String>,
    /// Optional VLESS post-quantum/custom encryption string.
    pub encryption: Option<String>,
    /// Optional UDP packet encoding (`"packetaddr"` or `"xudp"`).
    pub packet_encoding: Option<String>,
    /// Optional Clash `client-version` hint.
    pub client_version: Option<String>,
    /// Optional transport layer configuration.
    pub transport: Option<Transport>,
    /// Optional TLS configuration.
    pub tls: Option<TlsOptions>,
    /// Optional multiplexing settings.
    pub multiplex: Option<MultiplexOptions>,
}

/// Trojan outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrojanProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Authentication password.
    pub password: String,
    /// Optional transport layer configuration.
    pub transport: Option<Transport>,
    /// Optional TLS configuration.
    pub tls: Option<TlsOptions>,
    /// Optional multiplexing settings.
    pub multiplex: Option<MultiplexOptions>,
}

/// Hysteria v1 outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HysteriaProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Underlying protocol variant (`"udp"`, `"wechat-video"`, `"faketcp"`).
    pub protocol: Option<String>,
    /// Upload bandwidth string (for example `"50 Mbps"`).
    pub up: String,
    /// Download bandwidth string (for example `"100 Mbps"`).
    pub down: String,
    /// Optional obfuscation key.
    pub obfs: Option<String>,
    /// Optional authentication string.
    pub auth_str: Option<String>,
    /// TLS configuration.
    pub tls: TlsOptions,
}

/// Hysteria2 outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hysteria2Proxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Optional port-hopping ranges.
    pub server_ports: Vec<PortRange>,
    /// Optional port-hopping interval string (for example `"30s"`).
    pub hop_interval: Option<String>,
    /// Optional upload bandwidth limit in Mbps.
    pub up_mbps: Option<u64>,
    /// Optional download bandwidth limit in Mbps.
    pub down_mbps: Option<u64>,
    /// Authentication password.
    pub password: String,
    /// Optional Salamander obfuscation password.
    pub obfs_salamander_password: Option<String>,
    /// TLS configuration.
    pub tls: TlsOptions,
}

/// TUIC outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuicProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Client UUID.
    pub uuid: String,
    /// Optional password.
    pub password: Option<String>,
    /// Optional heartbeat interval in milliseconds.
    pub heartbeat_ms: Option<u64>,
    /// Whether 0-RTT handshake (`reduce-rtt`) is enabled.
    pub zero_rtt_handshake: Option<bool>,
    /// Optional UDP relay mode (`"native"` or `"quic"`).
    pub udp_relay_mode: Option<String>,
    /// Optional congestion control algorithm (`"cubic"`, `"new_reno"`, `"bbr"`).
    pub congestion_control: Option<String>,
    /// Whether UDP-over-stream is enabled.
    pub udp_over_stream: Option<bool>,
    /// TLS configuration.
    pub tls: TlsOptions,
}

/// AnyTLS outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnyTlsProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Authentication password.
    pub password: String,
    /// Optional interval between idle session pool checks.
    pub idle_session_check_interval: Option<Duration>,
    /// Optional idle session expiration timeout.
    pub idle_session_timeout: Option<Duration>,
    /// Optional minimum number of kept idle sessions.
    pub min_idle_session: Option<u32>,
    /// TLS configuration.
    pub tls: TlsOptions,
}

/// SSH outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// SSH login username.
    pub username: String,
    /// Optional SSH password.
    pub password: Option<String>,
    /// Optional private key content or path.
    pub private_key: Option<String>,
    /// Optional private key passphrase.
    pub private_key_passphrase: Option<String>,
    /// Expected server host keys.
    pub host_key: Vec<String>,
    /// Allowed server host key algorithms.
    pub host_key_algorithms: Vec<String>,
}

/// Snell outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnellProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Protocol version.
    pub version: u8,
    /// Pre-shared key.
    pub psk: String,
    /// Whether connection reuse is enabled.
    pub reuse: Option<bool>,
    /// Optional obfuscation mode (`"http"` or `"tls"`).
    pub obfs_mode: Option<String>,
    /// Optional obfuscation `Host` header or SNI.
    pub obfs_host: Option<String>,
    /// Optional obfuscation password.
    pub obfs_password: Option<String>,
    /// Optional obfuscation version.
    pub obfs_version: Option<u8>,
}

/// Single WireGuard or AmneziaWG peer configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardPeer {
    /// Peer endpoint hostname or IP address.
    pub server: Option<String>,
    /// Peer endpoint UDP port.
    pub port: Option<u16>,
    /// Peer public key in Base64.
    pub public_key: String,
    /// Optional pre-shared key in Base64.
    pub preshared_key: Option<String>,
    /// Allowed IP CIDR prefixes routed through this peer.
    pub allowed_ips: Vec<String>,
    /// Optional persistent keepalive interval in seconds.
    pub persistent_keepalive_interval: Option<u16>,
    /// Optional reserved header bytes.
    pub reserved: Option<Vec<u8>>,
}

/// AmneziaWG obfuscation options attached to a [`WireGuardProxy`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AmneziaWgOptions {
    /// Junk packet count.
    pub jc: Option<u32>,
    /// Minimum junk packet size.
    pub jmin: Option<u32>,
    /// Maximum junk packet size.
    pub jmax: Option<u32>,
    /// Init packet junk prefix size.
    pub s1: Option<u32>,
    /// Response packet junk prefix size.
    pub s2: Option<u32>,
    /// Cookie reply packet junk prefix size.
    pub s3: Option<u32>,
    /// Transport data packet junk prefix size.
    pub s4: Option<u32>,
    /// Init packet header magic value or range.
    pub h1: Option<RangeOrInt>,
    /// Response packet header magic value or range.
    pub h2: Option<RangeOrInt>,
    /// Underload packet header magic value or range.
    pub h3: Option<RangeOrInt>,
    /// Transport packet header magic value or range.
    pub h4: Option<RangeOrInt>,
    /// Custom signature packet 1.
    pub i1: Option<String>,
    /// Custom signature packet 2.
    pub i2: Option<String>,
    /// Custom signature packet 3.
    pub i3: Option<String>,
    /// Custom signature packet 4.
    pub i4: Option<String>,
    /// Custom signature packet 5.
    pub i5: Option<String>,
    /// Header protection key.
    pub header_protection_key: Option<String>,
    /// Content padding addition value or range.
    pub content_padding_addition: Option<RangeOrInt>,
    /// Rekey-after-time value or range.
    pub rekey_after_time: Option<RangeOrInt>,
    /// Rekey-timeout value or range.
    pub rekey_timeout: Option<RangeOrInt>,
    /// Reject-after-time value or range.
    pub reject_after_time: Option<RangeOrInt>,
    /// Keepalive timeout value or range.
    pub keepalive_timeout: Option<RangeOrInt>,
    /// Maximum handshake attempts value or range.
    pub max_handshake_attempts: Option<RangeOrInt>,
    /// Whether random trailers are enabled.
    pub random_trailers: Option<bool>,
    /// Whether cookies are disabled.
    pub disable_cookies: Option<bool>,
}

/// WireGuard or AmneziaWG endpoint settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardProxy {
    /// Local tunnel interface CIDR addresses.
    pub address_cidr: Vec<String>,
    /// Local private key in Base64.
    pub private_key: String,
    /// Optional tunnel MTU in bytes.
    pub mtu: Option<u32>,
    /// Configured remote peers.
    pub peers: Vec<WireGuardPeer>,
    /// Optional AmneziaWG extensions.
    pub awg: Option<AmneziaWgOptions>,
}

/// Tailscale endpoint settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TailscaleProxy {
    /// Optional authentication key.
    pub auth_key: Option<String>,
    /// Optional custom control server URL.
    pub control_url: Option<String>,
    /// Optional state directory path.
    pub state_directory: Option<String>,
    /// Whether the node registers as ephemeral.
    pub ephemeral: Option<bool>,
    /// Optional hostname advertised to the tailnet.
    pub hostname: Option<String>,
    /// Whether subnet routes are accepted.
    pub accept_routes: Option<bool>,
    /// Optional exit node name or IP.
    pub exit_node: Option<String>,
    /// Whether LAN access stays permitted while using an exit node.
    pub exit_node_allow_lan_access: Option<bool>,
}

/// OpenVPN control-channel wrapping mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpenVpnControlWrapType {
    /// `tls-auth` HMAC control packet authentication.
    TlsAuth,
    /// `tls-crypt` authenticated encryption of control packets.
    TlsCrypt,
    /// `tls-crypt-v2` per-client wrapped control-channel key.
    TlsCryptV2,
}

/// OpenVPN control-channel key wrapper settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenVpnControlWrap {
    /// Wrapper mode.
    pub wrap_type: OpenVpnControlWrapType,
    /// Static key material as non-blank PEM lines.
    pub key_pem: Vec<String>,
    /// Optional `tls-auth` key direction (`"server"` or `"client"`).
    pub direction: Option<String>,
}

/// OpenVPN client endpoint settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenVpnProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Optional device mode (for example `"tun"`).
    pub dev: Option<String>,
    /// Optional transport protocol (`"udp"` or `"tcp"`).
    pub proto: Option<String>,
    /// Optional authentication username.
    pub username: Option<String>,
    /// Optional authentication password.
    pub password: Option<String>,
    /// CA certificate chain as non-blank PEM lines.
    pub ca_pem: Vec<String>,
    /// Client certificate as non-blank PEM lines.
    pub client_certificate_pem: Vec<String>,
    /// Client private key as non-blank PEM lines.
    pub client_key_pem: Vec<String>,
    /// Optional control-channel wrapper (`tls-auth`, `tls-crypt`, `tls-crypt-v2`).
    pub control_wrap: Option<OpenVpnControlWrap>,
    /// Negotiable data channel ciphers.
    pub data_ciphers: Vec<String>,
    /// Fallback data channel cipher.
    pub data_ciphers_fallback: Option<String>,
    /// Legacy HMAC auth digest algorithm.
    pub auth: Option<String>,
    /// LZO compression mode.
    pub compression_lzo: Option<String>,
    /// Optional tunnel MTU in bytes.
    pub mtu: Option<u32>,
    /// Optional ping interval.
    pub ping_interval: Option<Duration>,
    /// Optional ping restart timeout.
    pub ping_restart: Option<Duration>,
    /// Optional TLS handshake window.
    pub handshake_window: Option<Duration>,
}

/// Mieru outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MieruProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Single server port when `port_range` is unset.
    pub port: Option<u16>,
    /// Server port range when `port` is unset.
    pub port_range: Option<PortRange>,
    /// Transport protocol (`"TCP"` or `"UDP"`).
    pub transport: String,
    /// Account username.
    pub username: String,
    /// Account password.
    pub password: String,
    /// Optional multiplexing level string.
    pub multiplexing: Option<String>,
    /// Optional handshake mode string.
    pub handshake_mode: Option<String>,
    /// Optional traffic pattern descriptor.
    pub traffic_pattern: Option<String>,
}

/// Sudoku HTTP mask settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SudokuHttpMask {
    /// Whether HTTP masking is enabled.
    pub enabled: bool,
    /// HTTP mask mode (`"legacy"`, `"stream"`, `"poll"`, `"auto"`, `"ws"`).
    pub mode: Option<String>,
    /// Optional `Host` header override.
    pub host: Option<String>,
    /// Optional URL path root.
    pub path_root: Option<String>,
    /// Optional TLS configuration wrapping the HTTP mask.
    pub tls: Option<TlsOptions>,
}

/// Sudoku outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SudokuProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Shared protocol key.
    pub key: String,
    /// Optional AEAD cipher (`"chacha20-poly1305"`, `"aes-128-gcm"`, `"none"`).
    pub aead_method: Option<String>,
    /// Optional minimum padding ratio (`0..=100`).
    pub padding_min: Option<u8>,
    /// Optional maximum padding ratio (`0..=100`).
    pub padding_max: Option<u8>,
    /// Optional table layout mode.
    pub table_type: Option<String>,
    /// Whether pure downlink mode is enabled.
    pub enable_pure_downlink: Option<bool>,
    /// Optional custom lookup table.
    pub custom_table: Option<String>,
    /// Optional list of custom lookup tables.
    pub custom_tables: Vec<String>,
    /// Optional multiplexing mode (`"off"`, `"auto"`, `"on"`).
    pub multiplex: Option<String>,
    /// Optional HTTP mask configuration.
    pub http_mask: Option<SudokuHttpMask>,
    /// Optional base TLS settings preserved for Clash round-trips.
    pub tls: Option<TlsOptions>,
}

/// ShadowQUIC outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowQuicProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Account username.
    pub username: String,
    /// Account password.
    pub password: String,
    /// Optional TLS SNI override.
    pub server_name: Option<String>,
    /// Ordered ALPN protocol list.
    pub alpn: Vec<String>,
    /// Optional congestion control algorithm (`"new_reno"`, `"bbr"`, `"cubic"`).
    pub congestion_control: Option<String>,
    /// Whether UDP-over-stream is enabled.
    pub udp_over_stream: Option<bool>,
    /// Whether 0-RTT handshake is enabled.
    pub zero_rtt_handshake: Option<bool>,
}

/// TrustTunnel outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustTunnelProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Account username.
    pub username: String,
    /// Account password.
    pub password: String,
    /// Whether periodic health checks are enabled.
    pub health_check: Option<bool>,
    /// Whether QUIC transport is enabled.
    pub quic: Option<bool>,
    /// Optional QUIC congestion control algorithm.
    pub quic_congestion_control: Option<String>,
    /// TLS configuration.
    pub tls: TlsOptions,
}

/// MASQUE outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueProxy {
    /// Server IP address or hostname.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Client private key.
    pub private_key: String,
    /// Optional endpoint public key.
    pub public_key: Option<String>,
    /// Optional tunnel IPv4 address.
    pub ipv4: Option<String>,
    /// Optional tunnel IPv6 address.
    pub ipv6: Option<String>,
    /// Optional MASQUE URI template.
    pub uri: Option<String>,
    /// Optional TLS SNI override.
    pub server_name: Option<String>,
    /// Optional tunnel MTU in bytes.
    pub mtu: Option<u32>,
    /// Whether server certificate verification is disabled.
    pub insecure: bool,
    /// Optional HTTP transport version (`"h3"` or `"h2"`).
    pub network: Option<String>,
}

/// Transport network used by NaiveProxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NaiveNetwork {
    /// HTTPS (HTTP/2 over TLS).
    Https,
    /// QUIC (HTTP/3 over QUIC/TLS).
    Quic,
    /// Plaintext HTTP (accepted by Mihomo only, not sing-box/Cronet or URI output).
    Http,
}

/// NaiveProxy outbound proxy settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NaiveProxy {
    /// Server hostname or IP address.
    pub server: String,
    /// Server port number.
    pub port: u16,
    /// Optional proxy authentication username.
    pub username: Option<String>,
    /// Optional proxy authentication password.
    pub password: Option<String>,
    /// Underlying HTTP, HTTPS, or QUIC transport network.
    pub network: NaiveNetwork,
    /// Optional concurrent connection count (`insecure_concurrency`).
    pub insecure_concurrency: Option<u32>,
    /// Extra HTTP headers sent with proxy requests.
    pub extra_headers: Vec<(String, String)>,
    /// Optional UDP-over-TCP framing configuration.
    pub udp_over_tcp: Option<UdpOverTcp>,
    /// Optional QUIC congestion control algorithm (`"bbr"`, `"bbr2"`, `"cubic"`, `"reno"`).
    pub quic_congestion_control: Option<String>,
    /// Optional HTTP/2 or QUIC stream receive window.
    pub stream_receive_window: Option<RangeOrInt>,
    /// Optional QUIC session receive window.
    pub quic_session_receive_window: Option<RangeOrInt>,
    /// Optional idle timeout in seconds.
    pub idle_timeout_secs: Option<u32>,
    /// Optional tunnel establishment timeout in seconds.
    pub tunnel_timeout_secs: Option<u32>,
    /// TLS configuration.
    pub tls: TlsOptions,
}

/// All 24 strongly typed proxy outbound and endpoint protocols supported by the IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrProtocol {
    /// Direct passthrough outbound.
    Direct,
    /// Reject/blackhole outbound.
    Block,
    /// HTTP/HTTPS proxy outbound.
    Http(HttpProxy),
    /// SOCKS5 proxy outbound.
    Socks5(Socks5Proxy),
    /// Shadowsocks proxy outbound.
    Shadowsocks(ShadowsocksProxy),
    /// ShadowTLS shell outbound.
    ShadowTls(ShadowTlsProxy),
    /// VMess proxy outbound.
    Vmess(Box<VmessProxy>),
    /// VLESS proxy outbound.
    Vless(Box<VlessProxy>),
    /// Trojan proxy outbound.
    Trojan(Box<TrojanProxy>),
    /// Hysteria v1 proxy outbound.
    Hysteria(HysteriaProxy),
    /// Hysteria2 proxy outbound.
    Hysteria2(Hysteria2Proxy),
    /// TUIC proxy outbound.
    Tuic(TuicProxy),
    /// AnyTLS proxy outbound.
    AnyTls(AnyTlsProxy),
    /// SSH proxy outbound.
    Ssh(SshProxy),
    /// Snell proxy outbound.
    Snell(SnellProxy),
    /// WireGuard or AmneziaWG endpoint.
    WireGuard(Box<WireGuardProxy>),
    /// Tailscale endpoint.
    Tailscale(TailscaleProxy),
    /// OpenVPN client endpoint.
    OpenVpn(Box<OpenVpnProxy>),
    /// Mieru proxy outbound.
    Mieru(MieruProxy),
    /// Sudoku proxy outbound.
    Sudoku(Box<SudokuProxy>),
    /// ShadowQUIC proxy outbound.
    ShadowQuic(ShadowQuicProxy),
    /// TrustTunnel proxy outbound.
    TrustTunnel(TrustTunnelProxy),
    /// MASQUE proxy outbound.
    Masque(MasqueProxy),
    /// NaiveProxy outbound.
    Naive(NaiveProxy),
}

impl IrProtocol {
    /// Returns the primary remote server hostname or IP dialed by this protocol, if any.
    #[must_use]
    pub fn entry_host(&self) -> Option<&str> {
        match self {
            Self::Direct | Self::Block | Self::Tailscale(_) => None,
            Self::Http(p) => Some(&p.server),
            Self::Socks5(p) => Some(&p.server),
            Self::Shadowsocks(p) => p.server.as_deref(),
            Self::ShadowTls(p) => Some(&p.server),
            Self::Vmess(p) => Some(&p.server),
            Self::Vless(p) => Some(&p.server),
            Self::Trojan(p) => Some(&p.server),
            Self::Hysteria(p) => Some(&p.server),
            Self::Hysteria2(p) => Some(&p.server),
            Self::Tuic(p) => Some(&p.server),
            Self::AnyTls(p) => Some(&p.server),
            Self::Ssh(p) => Some(&p.server),
            Self::Snell(p) => Some(&p.server),
            Self::WireGuard(p) => p.peers.first().and_then(|peer| peer.server.as_deref()),
            Self::OpenVpn(p) => Some(&p.server),
            Self::Mieru(p) => Some(&p.server),
            Self::Sudoku(p) => Some(&p.server),
            Self::ShadowQuic(p) => Some(&p.server),
            Self::TrustTunnel(p) => Some(&p.server),
            Self::Masque(p) => Some(&p.server),
            Self::Naive(p) => Some(&p.server),
        }
    }

    /// Returns a canonical lowercase protocol identifier suitable for diagnostics.
    #[must_use]
    pub const fn protocol_name(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Block => "block",
            Self::Http(_) => "http",
            Self::Socks5(_) => "socks5",
            Self::Shadowsocks(_) => "shadowsocks",
            Self::ShadowTls(_) => "shadowtls",
            Self::Vmess(_) => "vmess",
            Self::Vless(_) => "vless",
            Self::Trojan(_) => "trojan",
            Self::Hysteria(_) => "hysteria",
            Self::Hysteria2(_) => "hysteria2",
            Self::Tuic(_) => "tuic",
            Self::AnyTls(_) => "anytls",
            Self::Ssh(_) => "ssh",
            Self::Snell(_) => "snell",
            Self::WireGuard(_) => "wireguard",
            Self::Tailscale(_) => "tailscale",
            Self::OpenVpn(_) => "openvpn",
            Self::Mieru(_) => "mieru",
            Self::Sudoku(_) => "sudoku",
            Self::ShadowQuic(_) => "shadowquic",
            Self::TrustTunnel(_) => "trusttunnel",
            Self::Masque(_) => "masque",
            Self::Naive(_) => "naive",
        }
    }
}
