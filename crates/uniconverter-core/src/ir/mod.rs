//! Canonical proxy outbound intermediate representation (IR).
//!
//! Every dialect codec parses into and emits from these strongly typed structures without
//! embedding untyped `serde_json::Value` payloads.

mod dial;
mod mux;
mod node;
mod protocol;
mod tls;
mod transport;

pub use self::dial::{DialOptions, IpStrategy};
pub use self::mux::{BrutalSpeed, MultiplexOptions, MuxProtocol};
pub use self::node::{IrDocument, IrNode};
pub use self::protocol::{
    AmneziaWgOptions, AnyTlsProxy, HttpProxy, Hysteria2Proxy, HysteriaProxy, IrProtocol,
    MasqueProxy, MieruProxy, NaiveNetwork, NaiveProxy, OpenVpnControlWrap, OpenVpnControlWrapType,
    OpenVpnProxy, PortRange, ShadowQuicProxy, ShadowTlsProxy, ShadowsocksProxy, Sip003Plugin,
    SnellProxy, Socks5Proxy, SshProxy, SudokuHttpMask, SudokuProxy, TailscaleProxy, TrojanProxy,
    TrustTunnelProxy, TuicProxy, UdpOverTcp, VlessProxy, VmessProxy, WireGuardPeer, WireGuardProxy,
};
pub use self::tls::{
    ClientTlsIdentity, ECH_PEM_BEGIN, ECH_PEM_END, EchOptions, RealityOptions, TlsOptions,
    ech_base64_to_pem_lines, ech_pem_lines_to_base64, ech_pem_to_base64, format_sha256_base64,
    format_sha256_hex, format_sha256_hex_colons, join_pem_lines, parse_sha256_base64,
    parse_sha256_hex, split_pem_lines,
};
pub use self::transport::{
    GrpcTransport, H2Transport, Http1Transport, HttpUpgradeTransport, MkcpHeader, MkcpTransport,
    RangeOrInt, Transport, WsTransport, XhttpDownloadSettings, XhttpMode, XhttpReuseSettings,
    XhttpTransport,
};
