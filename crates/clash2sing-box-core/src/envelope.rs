//! Converted proxy envelope shared by protocol converters and config assembly.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Result of converting a single Clash proxy into sing-box entries.
///
/// Most proxies produce one outbound, while WireGuard produces an endpoint and Shadowsocks with
/// ShadowTLS produces a primary outbound chained onto an auxiliary ShadowTLS outbound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvertedProxy {
    /// Tag referenced by proxy groups, never an auxiliary outbound.
    pub tag: String,
    /// Generated sing-box outbounds, with the primary outbound first when chained.
    pub outbounds: Vec<Value>,
    /// Generated sing-box endpoints.
    pub endpoints: Vec<Value>,
}

fn extract_tag(entry: &Value) -> String {
    entry
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Wraps a single sing-box outbound.
#[must_use]
pub fn as_outbound(outbound: Value) -> ConvertedProxy {
    ConvertedProxy {
        tag: extract_tag(&outbound),
        outbounds: vec![outbound],
        endpoints: Vec::new(),
    }
}

/// Wraps a single sing-box endpoint.
#[must_use]
pub fn as_endpoint(endpoint: Value) -> ConvertedProxy {
    ConvertedProxy {
        tag: extract_tag(&endpoint),
        outbounds: Vec::new(),
        endpoints: vec![endpoint],
    }
}

/// Wraps a primary outbound together with auxiliary plumbing it detours through.
///
/// Only `primary`'s tag is offered to proxy groups.
#[must_use]
pub fn as_chain(primary: Value, auxiliary: Value) -> ConvertedProxy {
    ConvertedProxy {
        tag: extract_tag(&primary),
        outbounds: vec![primary, auxiliary],
        endpoints: Vec::new(),
    }
}

/// Returns the `type` field of the outbound or endpoint referenced by `proxy.tag`.
#[must_use]
pub fn primary_type(proxy: &ConvertedProxy) -> Option<&str> {
    proxy
        .outbounds
        .first()
        .or_else(|| proxy.endpoints.first())
        .and_then(|entry| entry.get("type"))
        .and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn wraps_outbound_endpoint_and_chain() {
        let out = as_outbound(json!({ "type": "trojan", "tag": "t1" }));
        assert_eq!(out.tag, "t1");
        assert_eq!(primary_type(&out), Some("trojan"));
        assert_eq!(out.endpoints, Vec::<Value>::new());

        let ep = as_endpoint(json!({ "type": "wireguard", "tag": "wg1" }));
        assert_eq!(ep.tag, "wg1");
        assert_eq!(primary_type(&ep), Some("wireguard"));
        assert_eq!(ep.outbounds, Vec::<Value>::new());

        let chain = as_chain(
            json!({ "type": "shadowsocks", "tag": "ss1", "detour": "ss1-stls" }),
            json!({ "type": "shadowtls", "tag": "ss1-stls" }),
        );
        assert_eq!(chain.tag, "ss1");
        assert_eq!(chain.outbounds.len(), 2);
        assert_eq!(primary_type(&chain), Some("shadowsocks"));
    }
}
