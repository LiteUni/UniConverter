//! Normalization warnings for Clash options that sing-box adjusts or ignores.

use super::RawProxyIdentity;
use crate::common::tls::certificate_sha256;
use crate::protocols::std_protocols::VLESS_FLOW;

/// Reports non-fatal adjustments between a Clash proxy and what sing-box can express.
pub(super) fn normalizations(proxy: &RawProxyIdentity<'_>) -> Vec<String> {
    let mut notes = Vec::new();

    if proxy.proxy_type == "vless"
        && let Some(flow) = proxy.flow
        && flow != VLESS_FLOW
    {
        notes.push(format!(
            "Normalized VLESS flow \"{flow}\" to \"{VLESS_FLOW}\" for proxy \"{}\"",
            proxy.name
        ));
    }
    if let Some(fingerprint) = proxy.fingerprint
        && certificate_sha256(fingerprint).is_none()
    {
        notes.push(format!(
            "Dropped \"fingerprint\" from proxy \"{}\": expected a hex SHA-256 certificate digest, which is what mihomo pins on; a browser name belongs in \"client-fingerprint\"",
            proxy.name
        ));
    }
    if proxy.udp_over_stream == Some(true) && proxy.udp_relay_mode.is_some() {
        notes.push(format!(
            "Dropped \"udp-relay-mode\" from proxy \"{}\": sing-box refuses it alongside udp-over-stream",
            proxy.name
        ));
    }
    if proxy.proxy_type == "anytls" && proxy.tfo == Some(true) {
        notes.push(format!(
            "Dropped \"tfo\" from proxy \"{}\": sing-box refuses it on the AnyTLS outbound",
            proxy.name
        ));
    }

    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(proxy_type: &'static str, name: &'static str) -> RawProxyIdentity<'static> {
        RawProxyIdentity {
            name,
            proxy_type,
            ip_version: None,
            flow: None,
            tfo: None,
            fingerprint: None,
            udp_relay_mode: None,
            udp_over_stream: None,
        }
    }

    #[test]
    fn emits_exact_warning_strings_for_all_normalizations() {
        let mut vless = raw("vless", "vless-flow");
        vless.flow = Some("xtls-rprx-direct");
        assert_eq!(
            normalizations(&vless),
            vec![
                "Normalized VLESS flow \"xtls-rprx-direct\" to \"xtls-rprx-vision\" for proxy \"vless-flow\""
            ]
        );

        let mut fp = raw("trojan", "home-01");
        fp.fingerprint = Some("chrome");
        assert_eq!(
            normalizations(&fp),
            vec![
                "Dropped \"fingerprint\" from proxy \"home-01\": expected a hex SHA-256 certificate digest, which is what mihomo pins on; a browser name belongs in \"client-fingerprint\""
            ]
        );

        let mut tuic = raw("tuic", "tuic-both");
        tuic.udp_over_stream = Some(true);
        tuic.udp_relay_mode = Some("native");
        assert_eq!(
            normalizations(&tuic),
            vec![
                "Dropped \"udp-relay-mode\" from proxy \"tuic-both\": sing-box refuses it alongside udp-over-stream"
            ]
        );

        let mut anytls = raw("anytls", "anytls-tfo");
        anytls.tfo = Some(true);
        assert_eq!(
            normalizations(&anytls),
            vec![
                "Dropped \"tfo\" from proxy \"anytls-tfo\": sing-box refuses it on the AnyTLS outbound"
            ]
        );
    }
}
