//! Top-level Clash + sing-box conversion orchestration.

mod domain_resolver;
mod groups;
mod normalizations;

use serde_json::{Map, Value};
use thiserror::Error;

use self::domain_resolver::apply_domain_resolver;
use self::groups::build_group_outbounds;
use self::normalizations::normalizations;
use crate::envelope::primary_type;
use crate::merge::merge_objects;
use crate::options::Options;
use crate::protocols::convert_proxy;

const IP_VERSIONS: &[&str] = &["dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"];
const NOT_LATENCY_TESTABLE: &[&str] = &["direct", "block"];

/// Output of converting Clash and sing-box inputs into one merged sing-box configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConvertResult {
    /// Merged sing-box configuration object.
    pub config: Map<String, Value>,
    /// Non-fatal warnings for skipped proxies and normalized values.
    pub warnings: Vec<String>,
}

/// Fatal error returned when conversion cannot construct a valid sing-box config.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConvertError {
    /// `--outbound-selector-default` points outside the available outbounds.
    #[error("Invalid outbound ordinal number {index}: there are {len} outbound(s)")]
    InvalidSelectorDefault {
        /// Requested selector default ordinal.
        index: isize,
        /// Number of selectable outbounds.
        len: usize,
    },
    /// A generated group tag collides with an existing outbound or group tag.
    #[error("Group tag \"{tag}\" collides with an existing outbound of that name")]
    GroupTagCollision {
        /// Colliding outbound or group tag.
        tag: String,
    },
    /// Evaluating a group regex against an outbound tag failed.
    #[error("Failed to match group \"{tag}\": {reason}")]
    GroupMatchFailed {
        /// Tag of the group whose matcher failed.
        tag: String,
        /// Error reported by the regex engine.
        reason: String,
    },
    /// Explicit `--outbound-no-urltest` exclusions left no member for `urltest-proxy`.
    #[error("Cannot build urltest-proxy: all outbounds are excluded by --outbound-no-urltest")]
    NoUrltestMembers,
}

struct RawProxyIdentity<'a> {
    name: &'a str,
    proxy_type: &'a str,
    ip_version: Option<&'a str>,
    flow: Option<&'a str>,
    tfo: Option<bool>,
    fingerprint: Option<&'a str>,
    udp_relay_mode: Option<&'a str>,
    udp_over_stream: Option<bool>,
}

fn parse_raw_identity(
    entry: &Value,
) -> Result<(&Map<String, Value>, RawProxyIdentity<'_>), String> {
    let Some(map) = entry.as_object() else {
        return Err("expected object".to_owned());
    };
    let name = match map.get("name") {
        Some(Value::String(value)) => value.as_str(),
        Some(_) => return Err("name: expected string".to_owned()),
        None => return Err("name: missing required string".to_owned()),
    };
    let proxy_type = match map.get("type") {
        Some(Value::String(value)) => value.as_str(),
        Some(_) => return Err("type: expected string".to_owned()),
        None => return Err("type: missing required string".to_owned()),
    };

    let ip_version = map
        .get("ip-version")
        .and_then(Value::as_str)
        .filter(|value| IP_VERSIONS.contains(value));
    let flow = map.get("flow").and_then(Value::as_str);
    let tfo = map.get("tfo").and_then(Value::as_bool);
    let fingerprint = map.get("fingerprint").and_then(Value::as_str);
    let udp_relay_mode = map.get("udp-relay-mode").and_then(Value::as_str);
    let udp_over_stream = map.get("udp-over-stream").and_then(Value::as_bool);

    Ok((
        map,
        RawProxyIdentity {
            name,
            proxy_type,
            ip_version,
            flow,
            tfo,
            fingerprint,
            udp_relay_mode,
            udp_over_stream,
        },
    ))
}

fn offer_tag(
    tag: String,
    entry_type: Option<&str>,
    selectable_tags: &mut Vec<String>,
    testable_tags: &mut Vec<String>,
) {
    selectable_tags.push(tag.clone());
    if !NOT_LATENCY_TESTABLE.contains(&entry_type.unwrap_or("")) {
        testable_tags.push(tag);
    }
}

fn adopt_singbox_entries(
    entries: Vec<Value>,
    kind: &str,
    sink: &mut Vec<Value>,
    selectable_tags: &mut Vec<String>,
    testable_tags: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    for (index, entry) in entries.into_iter().enumerate() {
        let Some(tag) = entry
            .as_object()
            .and_then(|map| map.get("tag"))
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            warnings.push(format!(
                "Skipping sing-box {kind} at index {index}: missing a string \"tag\""
            ));
            continue;
        };
        let entry_type = entry
            .as_object()
            .and_then(|map| map.get("type"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        sink.push(entry);
        offer_tag(tag, entry_type.as_deref(), selectable_tags, testable_tags);
    }
}

fn split_singbox_input(
    singbox_input: &Map<String, Value>,
    warnings: &mut Vec<String>,
) -> (Vec<Value>, Vec<Value>, Map<String, Value>) {
    let mut provided_outbounds = Vec::new();
    let mut provided_endpoints = Vec::new();
    let mut rest = Map::with_capacity(singbox_input.len());

    for (key, value) in singbox_input {
        match key.as_str() {
            "outbounds" => {
                if let Some(arr) = value.as_array() {
                    provided_outbounds.clone_from(arr);
                } else {
                    warnings.push(
                        "Ignoring invalid sing-box \"outbounds\" section: expected array"
                            .to_owned(),
                    );
                }
            }
            "endpoints" => {
                if let Some(arr) = value.as_array() {
                    provided_endpoints.clone_from(arr);
                } else {
                    warnings.push(
                        "Ignoring invalid sing-box \"endpoints\" section: expected array"
                            .to_owned(),
                    );
                }
            }
            _ => {
                rest.insert(key.clone(), value.clone());
            }
        }
    }

    (provided_outbounds, provided_endpoints, rest)
}

/// Converts merged Clash and sing-box configuration objects into a single sing-box config.
///
/// # Errors
///
/// Returns [`ConvertError`] when selector defaults are out of range, group tags collide, or a
/// group matcher fails to evaluate.
pub fn convert(
    clash_input: &Map<String, Value>,
    singbox_input: &Map<String, Value>,
    options: &Options,
) -> Result<ConvertResult, ConvertError> {
    let mut warnings = Vec::new();
    let mut all_outbounds = Vec::new();
    let mut all_endpoints = Vec::new();
    let mut selectable_tags = Vec::new();
    let mut testable_tags = Vec::new();

    if let Some(proxies) = clash_input.get("proxies").and_then(Value::as_array) {
        for (index, entry) in proxies.iter().enumerate() {
            let (proxy_map, identity) = match parse_raw_identity(entry) {
                Ok(parsed) => parsed,
                Err(reason) => {
                    warnings.push(format!("Skipping proxy at index {index}: {reason}"));
                    continue;
                }
            };

            let mut envelope = match convert_proxy(proxy_map, options.variant) {
                Ok(converted) => converted,
                Err(err) => {
                    warnings.push(format!(
                        "Skipping proxy \"{}\" (type: {}): {}",
                        identity.name, identity.proxy_type, err.message
                    ));
                    continue;
                }
            };

            warnings.extend(normalizations(&identity));
            apply_domain_resolver(&mut envelope, identity.ip_version, options);
            let kind = primary_type(&envelope).map(str::to_owned);
            let tag = envelope.tag;
            all_outbounds.extend(envelope.outbounds);
            all_endpoints.extend(envelope.endpoints);
            offer_tag(
                tag,
                kind.as_deref(),
                &mut selectable_tags,
                &mut testable_tags,
            );
        }
    }

    let (provided_outbounds, provided_endpoints, rest_of_singbox) =
        split_singbox_input(singbox_input, &mut warnings);
    adopt_singbox_entries(
        provided_outbounds,
        "outbound",
        &mut all_outbounds,
        &mut selectable_tags,
        &mut testable_tags,
        &mut warnings,
    );
    adopt_singbox_entries(
        provided_endpoints,
        "endpoint",
        &mut all_endpoints,
        &mut selectable_tags,
        &mut testable_tags,
        &mut warnings,
    );

    let group_outbounds =
        build_group_outbounds(&selectable_tags, &testable_tags, options.outbound.as_ref())?;
    warnings.extend(group_outbounds.warnings);

    let mut combined_outbounds = group_outbounds.outbounds;
    combined_outbounds.extend(all_outbounds);

    let mut generated = Map::new();
    generated.insert("outbounds".to_owned(), Value::Array(combined_outbounds));
    if !all_endpoints.is_empty() {
        generated.insert("endpoints".to_owned(), Value::Array(all_endpoints));
    }

    Ok(ConvertResult {
        config: merge_objects([generated, rest_of_singbox]),
        warnings,
    })
}
