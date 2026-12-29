//! Mapping from mihomo `smux` options to sing-box `multiplex`.

use serde_json::{Map, Value};

use super::{
    CommonError, insert_if_some, optional_bool, optional_number, optional_object, optional_str,
};

const VALID_PROTOCOLS: &[&str] = &["smux", "yamux", "h2mux"];

/// Converts mihomo's `smux` block into a sing-box `multiplex` object.
///
/// Drops `statistic` and `only-tcp`, which have no sing-box equivalent.
///
/// # Errors
///
/// Returns [`CommonError`] when `smux` or any recognized subfield has an invalid type or value.
pub fn convert_multiplex(smux: Option<&Value>) -> Result<Option<Value>, CommonError> {
    let Some(value) = smux.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let obj = value
        .as_object()
        .ok_or_else(|| CommonError::field("smux", "expected object"))?;
    if optional_bool(obj, "enabled", "smux.enabled")? != Some(true) {
        return Ok(None);
    }

    let mut out = Map::new();
    out.insert("enabled".to_owned(), Value::Bool(true));

    if let Some(protocol) = optional_str(obj, "protocol", "smux.protocol")? {
        if !VALID_PROTOCOLS.contains(&protocol) {
            return Err(CommonError::field(
                "smux.protocol",
                format!("unsupported multiplex protocol \"{protocol}\""),
            ));
        }
        out.insert("protocol".to_owned(), Value::String(protocol.to_owned()));
    }

    insert_if_some(
        &mut out,
        "max_connections",
        optional_number(obj, "max-connections", "smux.max-connections")?,
    );
    insert_if_some(
        &mut out,
        "min_streams",
        optional_number(obj, "min-streams", "smux.min-streams")?,
    );
    insert_if_some(
        &mut out,
        "max_streams",
        optional_number(obj, "max-streams", "smux.max-streams")?,
    );
    insert_if_some(
        &mut out,
        "padding",
        optional_bool(obj, "padding", "smux.padding")?.map(Value::Bool),
    );

    if let Some(brutal) = optional_object(obj, "brutal-opts", "smux.brutal-opts")?
        && optional_bool(brutal, "enabled", "smux.brutal-opts.enabled")? == Some(true)
    {
        let mut brutal_out = Map::new();
        brutal_out.insert("enabled".to_owned(), Value::Bool(true));
        insert_if_some(
            &mut brutal_out,
            "up_mbps",
            optional_number(brutal, "up", "smux.brutal-opts.up")?,
        );
        insert_if_some(
            &mut brutal_out,
            "down_mbps",
            optional_number(brutal, "down", "smux.brutal-opts.down")?,
        );
        out.insert("brutal".to_owned(), Value::Object(brutal_out));
    }

    Ok(Some(Value::Object(out)))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn maps_smux_and_brutal_options() {
        let smux = json!({
            "enabled": true,
            "protocol": "yamux",
            "max-connections": 4,
            "min-streams": 8,
            "max-streams": 16,
            "padding": true,
            "statistic": true,
            "only-tcp": true,
            "brutal-opts": { "enabled": true, "up": 50, "down": 100 },
        });
        assert_eq!(
            convert_multiplex(Some(&smux)).unwrap(),
            Some(json!({
                "enabled": true,
                "protocol": "yamux",
                "max_connections": 4,
                "min_streams": 8,
                "max_streams": 16,
                "padding": true,
                "brutal": { "enabled": true, "up_mbps": 50, "down_mbps": 100 },
            }))
        );
    }

    #[test]
    fn returns_none_when_absent_or_disabled() {
        assert_eq!(convert_multiplex(None).unwrap(), None);
        assert_eq!(convert_multiplex(Some(&json!({}))).unwrap(), None);
        assert_eq!(
            convert_multiplex(Some(&json!({ "enabled": false }))).unwrap(),
            None
        );
    }
}
