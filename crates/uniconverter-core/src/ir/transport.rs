//! Canonical V2Ray, Xray, Clash, and Hiddify transport configurations.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use crate::ir::tls::TlsOptions;

/// Value that accepts either an integer or a range expression such as `"100-1000"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeOrInt {
    /// Exact non-negative integer value.
    Int(u64),
    /// String range expression preserved verbatim.
    Range(String),
}

impl RangeOrInt {
    /// Returns `true` when the value represents a strictly positive upper bound.
    #[must_use]
    pub fn is_positive_upper_bound(&self) -> bool {
        match self {
            Self::Int(n) => *n > 0,
            Self::Range(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return false;
                }
                let upper = trimmed.rsplit('-').next().unwrap_or("");
                upper
                    .parse::<f64>()
                    .is_ok_and(|num| num.is_finite() && num > 0.0)
            }
        }
    }
}

impl fmt::Display for RangeOrInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Int(n) => write!(f, "{n}"),
            Self::Range(raw) => f.write_str(raw),
        }
    }
}

/// HTTP/1.1 transport settings (`http-opts` in Clash).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Http1Transport {
    /// HTTP request method (for example `"GET"` or `"PUT"`).
    pub method: Option<String>,
    /// Candidate request paths.
    pub paths: Vec<String>,
    /// Request headers mapped to multi-value header lists.
    pub headers: BTreeMap<String, Vec<String>>,
}

/// HTTP/2 transport settings (`h2-opts` in Clash).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct H2Transport {
    /// Candidate `Host` header values.
    pub hosts: Vec<String>,
    /// Request path.
    pub path: Option<String>,
}

/// WebSocket transport settings (`ws-opts` in Clash).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WsTransport {
    /// WebSocket request path.
    pub path: Option<String>,
    /// Request headers sent during the HTTP upgrade handshake.
    pub headers: BTreeMap<String, String>,
    /// Maximum early-data bytes carried in the handshake header.
    pub max_early_data: Option<u32>,
    /// Header name carrying early data (for example `"Sec-WebSocket-Protocol"`).
    pub early_data_header_name: Option<String>,
}

/// HTTP Upgrade transport settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpUpgradeTransport {
    /// Request path.
    pub path: Option<String>,
    /// Request headers sent during the HTTP upgrade handshake.
    pub headers: BTreeMap<String, String>,
    /// Clash `v2ray-http-upgrade-fast-open` flag.
    pub fast_open: Option<bool>,
}

/// gRPC transport settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrpcTransport {
    /// gRPC service name.
    pub service_name: Option<String>,
    /// Optional HTTP/2 `:authority` header override.
    pub authority: Option<String>,
    /// Whether gRPC multi-mode is enabled.
    pub multi_mode: Option<bool>,
}

/// Supported XHTTP transfer modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XhttpMode {
    /// Automatically pick a transfer mode based on transport and server.
    Auto,
    /// Separate packetized uplink POST requests and downlink stream.
    PacketUp,
    /// Streaming uplink and streaming downlink on separate requests.
    StreamUp,
    /// Bidirectional stream over a single request.
    StreamOne,
}

impl XhttpMode {
    /// Returns the wire name used by Clash, Hiddify, and Xray.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::PacketUp => "packet-up",
            Self::StreamUp => "stream-up",
            Self::StreamOne => "stream-one",
        }
    }
}

impl fmt::Display for XhttpMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for XhttpMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "packet-up" => Ok(Self::PacketUp),
            "stream-up" => Ok(Self::StreamUp),
            "stream-one" => Ok(Self::StreamOne),
            other => Err(format!("unsupported xhttp mode \"{other}\"")),
        }
    }
}

/// XHTTP XMUX connection reuse settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XhttpReuseSettings {
    /// Maximum concurrent streams per connection.
    pub max_concurrency: Option<RangeOrInt>,
    /// Maximum pooled connections.
    pub max_connections: Option<RangeOrInt>,
    /// Maximum reuse times per connection.
    pub c_max_reuse_times: Option<RangeOrInt>,
    /// Maximum HTTP requests per connection.
    pub h_max_request_times: Option<RangeOrInt>,
    /// Maximum connection lifetime in seconds.
    pub h_max_reusable_secs: Option<RangeOrInt>,
    /// HTTP keep-alive period in seconds.
    pub h_keep_alive_period: Option<i64>,
}

/// Separate downlink endpoint and TLS overrides for split XHTTP sessions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XhttpDownloadSettings {
    /// Optional downlink server hostname or IP override.
    pub server: Option<String>,
    /// Optional downlink server port override.
    pub port: Option<u16>,
    /// Optional downlink `Host` header override.
    pub host: Option<String>,
    /// Optional downlink request path override.
    pub path: Option<String>,
    /// Optional downlink HTTP headers override.
    pub headers: BTreeMap<String, String>,
    /// Optional downlink XMUX reuse settings override.
    pub reuse_settings: Option<XhttpReuseSettings>,
    /// Optional downlink TLS configuration override.
    pub tls: Option<TlsOptions>,
}

/// Full XHTTP (`SplitHTTP`) transport parameters across Clash, Hiddify, and Xray.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XhttpTransport {
    /// XHTTP transfer mode.
    pub mode: Option<XhttpMode>,
    /// Request path.
    pub path: Option<String>,
    /// `Host` header override.
    pub host: Option<String>,
    /// Additional HTTP request headers (excluding `Host` when normalized).
    pub headers: BTreeMap<String, String>,
    /// Whether gRPC framing headers are disabled.
    pub no_grpc_header: Option<bool>,
    /// Padding length range or fixed integer in bytes.
    pub x_padding_bytes: Option<RangeOrInt>,
    /// Whether padding obfuscation mode is enabled.
    pub x_padding_obfs_mode: Option<bool>,
    /// Query or header key carrying padding.
    pub x_padding_key: Option<String>,
    /// HTTP header name carrying padding.
    pub x_padding_header: Option<String>,
    /// Padding placement strategy.
    pub x_padding_placement: Option<String>,
    /// Padding generation method.
    pub x_padding_method: Option<String>,
    /// HTTP method used for uplink requests.
    pub uplink_http_method: Option<String>,
    /// Session identifier placement strategy.
    pub session_placement: Option<String>,
    /// Session identifier key name.
    pub session_key: Option<String>,
    /// Sequence number placement strategy.
    pub seq_placement: Option<String>,
    /// Sequence number key name.
    pub seq_key: Option<String>,
    /// Uplink payload placement strategy.
    pub uplink_data_placement: Option<String>,
    /// Uplink payload key name.
    pub uplink_data_key: Option<String>,
    /// Positive uplink chunk size in bytes.
    pub uplink_chunk_size: Option<u64>,
    /// Maximum bytes per uplink POST request.
    pub sc_max_each_post_bytes: Option<RangeOrInt>,
    /// Minimum interval between uplink POST requests in milliseconds.
    pub sc_min_posts_interval_ms: Option<RangeOrInt>,
    /// XMUX connection reuse settings.
    pub reuse_settings: Option<XhttpReuseSettings>,
    /// Separate downlink connection settings (incompatible with [`XhttpMode::StreamOne`]).
    pub download_settings: Option<XhttpDownloadSettings>,
}

/// mKCP packet header obfuscation types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MkcpHeader {
    /// SRTP header camouflage (`srtp`).
    Srtp,
    /// uTP header camouflage (`utp`).
    Utp,
    /// `WeChat` video header camouflage (`wechat-video` / `wechat`).
    WechatVideo,
    /// DTLS header camouflage (`dtls`).
    Dtls,
    /// WireGuard header camouflage (`wireguard`).
    Wireguard,
    /// DNS header camouflage (`dns`).
    Dns,
}

impl MkcpHeader {
    /// Returns the Clash/Xray/V2Fly header name.
    #[must_use]
    pub const fn as_clash_str(self) -> &'static str {
        match self {
            Self::Srtp => "srtp",
            Self::Utp => "utp",
            Self::WechatVideo => "wechat-video",
            Self::Dtls => "dtls",
            Self::Wireguard => "wireguard",
            Self::Dns => "dns",
        }
    }

    /// Returns the Hiddify `mkcp-legacy` header name.
    #[must_use]
    pub const fn as_hiddify_str(self) -> &'static str {
        match self {
            Self::Srtp => "srtp",
            Self::Utp => "utp",
            Self::WechatVideo => "wechat",
            Self::Dtls => "dtls",
            Self::Wireguard => "wireguard",
            Self::Dns => "dns",
        }
    }
}

/// mKCP transport parameters across Clash, Hiddify, Xray, and V2Fly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MkcpTransport {
    /// Maximum transmission unit in bytes.
    pub mtu: Option<u32>,
    /// Transmission time interval in milliseconds.
    pub tti: Option<u32>,
    /// Uplink capacity in MB/s.
    pub uplink_capacity: Option<u32>,
    /// Downlink capacity in MB/s.
    pub downlink_capacity: Option<u32>,
    /// Whether congestion control is enabled.
    pub congestion: Option<bool>,
    /// Read buffer size.
    pub read_buffer: Option<u32>,
    /// Write buffer size (mapped to `max_sending_window` in Hiddify).
    pub write_buffer: Option<u32>,
    /// Optional obfuscation seed string.
    pub seed: Option<String>,
    /// Optional packet header obfuscation type.
    pub header: Option<MkcpHeader>,
}

/// Canonical transport layer carried over TCP, TLS, or UDP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    /// HTTP/1.1 request/response transport.
    RawHttp(Http1Transport),
    /// HTTP/2 transport.
    H2(H2Transport),
    /// WebSocket transport.
    Ws(WsTransport),
    /// HTTP Upgrade transport.
    HttpUpgrade(HttpUpgradeTransport),
    /// gRPC transport.
    Grpc(GrpcTransport),
    /// XHTTP (`SplitHTTP`) transport.
    Xhttp(Box<XhttpTransport>),
    /// mKCP transport.
    Mkcp(MkcpTransport),
}
