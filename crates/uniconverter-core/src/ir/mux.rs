//! Multiplexing options shared across stream-oriented proxy protocols.

/// Underlying multiplexing wire protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MuxProtocol {
    /// `smux` multiplexing protocol.
    Smux,
    /// `yamux` multiplexing protocol.
    Yamux,
    /// `h2mux` (HTTP/2-based) multiplexing protocol.
    H2Mux,
}

/// TCP Brutal congestion control bandwidth limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrutalSpeed {
    /// Upload bandwidth cap in Mbps.
    pub up_mbps: u64,
    /// Download bandwidth cap in Mbps.
    pub down_mbps: u64,
}

/// Connection multiplexing settings across Clash, sing-box, Hiddify, Xray, and V2Fly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultiplexOptions {
    /// Multiplexing wire protocol, when explicitly chosen.
    pub protocol: Option<MuxProtocol>,
    /// Maximum number of pooled carrier connections.
    pub max_connections: Option<u32>,
    /// Minimum number of streams before opening a new carrier connection.
    pub min_streams: Option<u32>,
    /// Maximum number of streams multiplexed onto a single carrier connection.
    pub max_streams: Option<u32>,
    /// Whether padding is enabled on multiplexed frames.
    pub padding: Option<bool>,
    /// Optional TCP Brutal rate limits.
    pub brutal: Option<BrutalSpeed>,
    /// Xray/V2Fly TCP stream concurrency (`-1` disables TCP mux in Xray).
    pub concurrency: Option<i32>,
    /// Xray XUDP concurrency limit.
    pub xudp_concurrency: Option<i32>,
    /// Xray XUDP handling mode for UDP port 443 traffic (for example `"reject"` or `"allow"`).
    pub xudp_proxy_udp443: Option<String>,
}
