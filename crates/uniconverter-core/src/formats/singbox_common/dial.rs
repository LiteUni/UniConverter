//! Shared sing-box and Hiddify dial-field mapping (`detour`, `domain_resolver`, `network`).

use serde_json::{Map, Value};

use crate::formats::EmitOptions;
use crate::ir::{DialOptions, IpStrategy};
use crate::wire::helpers::{self, FieldError};

const fn strategy_to_wire(strategy: IpStrategy) -> Option<&'static str> {
    match strategy {
        IpStrategy::Dual => None,
        IpStrategy::Ipv4Only => Some("ipv4_only"),
        IpStrategy::Ipv6Only => Some("ipv6_only"),
        IpStrategy::PreferIpv4 => Some("prefer_ipv4"),
        IpStrategy::PreferIpv6 => Some("prefer_ipv6"),
    }
}

fn wire_to_strategy(raw: &str, path: &str) -> Result<IpStrategy, FieldError> {
    match raw {
        "ipv4_only" => Ok(IpStrategy::Ipv4Only),
        "ipv6_only" => Ok(IpStrategy::Ipv6Only),
        "prefer_ipv4" => Ok(IpStrategy::PreferIpv4),
        "prefer_ipv6" => Ok(IpStrategy::PreferIpv6),
        other => Err(FieldError::field(
            path,
            format!("unsupported domain_resolver strategy \"{other}\""),
        )),
    }
}

/// Parses shared dial fields from a sing-box outbound or endpoint object.
///
/// When `read_network` is `true`, `"network": "tcp"` maps to `udp_enabled = Some(false)`.
///
/// # Errors
///
/// Returns [`FieldError`] when any recognized dial field has an invalid type or value.
pub(crate) fn parse_dial_fields(
    obj: &Map<String, Value>,
    read_network: bool,
) -> Result<DialOptions, FieldError> {
    let mut dial = DialOptions {
        detour: helpers::optional_str(obj, "detour", "detour")?.map(str::to_owned),
        bind_interface: helpers::optional_str(obj, "bind_interface", "bind_interface")?
            .map(str::to_owned),
        routing_mark: helpers::optional_u32(obj, "routing_mark", "routing_mark")?,
        send_through: None,
        tcp_fast_open: helpers::optional_bool(obj, "tcp_fast_open", "tcp_fast_open")?,
        tcp_multi_path: helpers::optional_bool(obj, "tcp_multi_path", "tcp_multi_path")?,
        udp_enabled: None,
        ip_version: None,
    };

    if read_network && let Some(network) = helpers::optional_str(obj, "network", "network")? {
        match network {
            "tcp" => dial.udp_enabled = Some(false),
            "udp" => {}
            other => {
                return Err(FieldError::field(
                    "network",
                    format!("unsupported network value \"{other}\""),
                ));
            }
        }
    }

    if let Some(resolver) = obj.get("domain_resolver").filter(|v| !v.is_null()) {
        if let Some(resolver_obj) = resolver.as_object() {
            if let Some(strategy) =
                helpers::optional_str(resolver_obj, "strategy", "domain_resolver.strategy")?
            {
                dial.ip_version = Some(wire_to_strategy(strategy, "domain_resolver.strategy")?);
            } else {
                dial.ip_version = Some(IpStrategy::Dual);
            }
        } else if !resolver.is_string() {
            return Err(FieldError::field(
                "domain_resolver",
                "expected object or string",
            ));
        }
    }

    Ok(dial)
}

/// Emits shared sing-box dial fields onto `out`.
///
/// Set `emit_tfo` to `false` for `anytls` (sing-box aborts when `tcp_fast_open` is present).
/// Set `emit_network` to `true` only on outbound types that accept `network: "tcp"`.
pub(crate) fn emit_dial_fields(
    out: &mut Map<String, Value>,
    dial: &DialOptions,
    options: &EmitOptions,
    emit_tfo: bool,
    emit_network: bool,
) {
    helpers::insert_if_some(
        out,
        "detour",
        dial.detour.as_deref().map(|s| Value::String(s.to_owned())),
    );
    helpers::insert_if_some(
        out,
        "bind_interface",
        dial.bind_interface
            .as_deref()
            .map(|s| Value::String(s.to_owned())),
    );
    helpers::insert_if_some(
        out,
        "routing_mark",
        dial.routing_mark.map(|m| Value::Number(m.into())),
    );
    if emit_tfo {
        helpers::insert_if_some(out, "tcp_fast_open", dial.tcp_fast_open.map(Value::Bool));
    }
    helpers::insert_if_some(out, "tcp_multi_path", dial.tcp_multi_path.map(Value::Bool));
    if emit_network && dial.udp_enabled == Some(false) {
        out.insert("network".to_owned(), Value::String("tcp".to_owned()));
    }
    apply_domain_resolver(out, dial.ip_version, options);
}

/// Attaches `domain_resolver` when both `options.domain_resolver_tag` and `ip_version` are set
/// and `out` carries a non-null `server` field.
pub(crate) fn apply_domain_resolver(
    out: &mut Map<String, Value>,
    ip_version: Option<IpStrategy>,
    options: &EmitOptions,
) {
    let Some(resolver_tag) = options.domain_resolver_tag.as_deref() else {
        return;
    };
    let Some(version) = ip_version else {
        return;
    };
    if out.get("server").is_none_or(Value::is_null) {
        return;
    }

    let mut resolver = Map::new();
    resolver.insert("server".to_owned(), Value::String(resolver_tag.to_owned()));
    if let Some(strategy) = strategy_to_wire(version) {
        resolver.insert("strategy".to_owned(), Value::String(strategy.to_owned()));
    }
    out.insert("domain_resolver".to_owned(), Value::Object(resolver));
}
