//! Shared dial-field and `network` mapping from mihomo proxies to sing-box outbounds.

use serde_json::{Map, Value};

use super::{CommonError, insert_if_some, optional_bool, optional_number, optional_str};

/// Maps mihomo's per-proxy dial options onto sing-box's shared dial fields in `out`.
///
/// Does not emit `network`: only some sing-box outbounds accept it, and sing-box rejects configs
/// with unknown keys.
///
/// # Errors
///
/// Returns [`CommonError`] when a dial field has an unexpected JSON type.
pub fn insert_dial_fields(
    out: &mut Map<String, Value>,
    proxy: &Map<String, Value>,
) -> Result<(), CommonError> {
    insert_if_some(
        out,
        "detour",
        optional_str(proxy, "dialer-proxy", "dialer-proxy")?.map(|s| Value::String(s.to_owned())),
    );
    insert_if_some(
        out,
        "bind_interface",
        optional_str(proxy, "interface-name", "interface-name")?
            .map(|s| Value::String(s.to_owned())),
    );
    insert_if_some(
        out,
        "routing_mark",
        optional_number(proxy, "routing-mark", "routing-mark")?,
    );
    insert_if_some(
        out,
        "tcp_fast_open",
        optional_bool(proxy, "tfo", "tfo")?.map(Value::Bool),
    );
    insert_if_some(
        out,
        "tcp_multi_path",
        optional_bool(proxy, "mptcp", "mptcp")?.map(Value::Bool),
    );
    Ok(())
}

/// Narrows sing-box's `network` to `"tcp"` when Clash explicitly sets `udp: false`.
///
/// # Errors
///
/// Returns [`CommonError`] when `udp` is present and not a boolean.
pub fn convert_network(proxy: &Map<String, Value>) -> Result<Option<&'static str>, CommonError> {
    Ok(match optional_bool(proxy, "udp", "udp")? {
        Some(false) => Some("tcp"),
        Some(true) | None => None,
    })
}

/// Inserts `network: "tcp"` into `out` when Clash explicitly disables UDP.
///
/// # Errors
///
/// Returns [`CommonError`] when `udp` is present and not a boolean.
pub fn insert_network_field(
    out: &mut Map<String, Value>,
    proxy: &Map<String, Value>,
) -> Result<(), CommonError> {
    if let Some(network) = convert_network(proxy)? {
        out.insert("network".to_owned(), Value::String(network.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            other => panic!("expected object, got {other}"),
        }
    }

    #[test]
    fn maps_all_dial_options_without_network() {
        let proxy = object(json!({
            "udp": false,
            "tfo": true,
            "mptcp": true,
            "interface-name": "utun0",
            "routing-mark": 255,
            "dialer-proxy": "upstream",
        }));
        let mut out = Map::new();
        insert_dial_fields(&mut out, &proxy).unwrap();
        assert_eq!(
            Value::Object(out),
            json!({
                "detour": "upstream",
                "bind_interface": "utun0",
                "routing_mark": 255,
                "tcp_fast_open": true,
                "tcp_multi_path": true,
            })
        );
    }

    #[test]
    fn narrows_network_only_when_udp_is_false() {
        assert_eq!(
            convert_network(&object(json!({ "udp": false }))).unwrap(),
            Some("tcp")
        );
        assert_eq!(
            convert_network(&object(json!({ "udp": true }))).unwrap(),
            None
        );
        assert_eq!(convert_network(&object(json!({}))).unwrap(), None);
    }
}
