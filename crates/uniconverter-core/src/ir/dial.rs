//! Outbound dialing options shared across proxy protocols.

/// Preferred address-family resolution strategy when dialing a proxy server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpStrategy {
    /// Resolve and dial both IPv4 and IPv6 addresses.
    Dual,
    /// Restrict dialing to IPv4 addresses only.
    Ipv4Only,
    /// Restrict dialing to IPv6 addresses only.
    Ipv6Only,
    /// Prefer IPv4 addresses while allowing IPv6 fallback.
    PreferIpv4,
    /// Prefer IPv6 addresses while allowing IPv4 fallback.
    PreferIpv6,
}

/// Transport-independent socket dialing options attached to an [`crate::ir::IrNode`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DialOptions {
    /// Tag of another node through which this node's traffic is dialled.
    pub detour: Option<String>,
    /// Local network interface name bound for outbound sockets.
    pub bind_interface: Option<String>,
    /// Linux socket routing mark (`SO_MARK`).
    pub routing_mark: Option<u32>,
    /// Source IP address bound for outbound connections (used by Xray/V2Fly).
    pub send_through: Option<String>,
    /// Whether TCP Fast Open is explicitly enabled or disabled.
    pub tcp_fast_open: Option<bool>,
    /// Whether Multipath TCP is explicitly enabled or disabled.
    pub tcp_multi_path: Option<bool>,
    /// Whether UDP forwarding is explicitly enabled or disabled.
    pub udp_enabled: Option<bool>,
    /// Address-family preference for resolving the server hostname.
    pub ip_version: Option<IpStrategy>,
}

impl DialOptions {
    /// Returns `true` when no dial option is set.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.detour.is_none()
            && self.bind_interface.is_none()
            && self.routing_mark.is_none()
            && self.send_through.is_none()
            && self.tcp_fast_open.is_none()
            && self.tcp_multi_path.is_none()
            && self.udp_enabled.is_none()
            && self.ip_version.is_none()
    }
}
