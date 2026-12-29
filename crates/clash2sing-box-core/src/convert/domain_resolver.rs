//! Per-outbound `domain_resolver` mapping from Clash `ip-version` settings.

use serde_json::{Map, Value};

use crate::envelope::ConvertedProxy;
use crate::options::Options;

fn ip_version_strategy(ip_version: &str) -> Option<&'static str> {
    match ip_version {
        "ipv4" => Some("ipv4_only"),
        "ipv6" => Some("ipv6_only"),
        "ipv4-prefer" => Some("prefer_ipv4"),
        "ipv6-prefer" => Some("prefer_ipv6"),
        _ => None,
    }
}

/// Attaches `domain_resolver` to every converted entry carrying a non-null `server` field.
pub(super) fn apply_domain_resolver(
    envelope: &mut ConvertedProxy,
    ip_version: Option<&str>,
    options: &Options,
) {
    let Some(resolver_tag) = options
        .outbound
        .as_ref()
        .and_then(|outbound| outbound.domainresolver.as_ref())
        .and_then(|resolver| resolver.tag.as_deref())
    else {
        return;
    };
    let Some(version) = ip_version else {
        return;
    };

    let mut resolver = Map::new();
    resolver.insert("server".to_owned(), Value::String(resolver_tag.to_owned()));
    if let Some(strategy) = ip_version_strategy(version) {
        resolver.insert("strategy".to_owned(), Value::String(strategy.to_owned()));
    }
    let resolver_value = Value::Object(resolver);

    for entry in envelope
        .outbounds
        .iter_mut()
        .chain(envelope.endpoints.iter_mut())
    {
        if let Some(map) = entry.as_object_mut()
            && map.get("server").is_some_and(|server| !server.is_null())
        {
            map.insert("domain_resolver".to_owned(), resolver_value.clone());
        }
    }
}
