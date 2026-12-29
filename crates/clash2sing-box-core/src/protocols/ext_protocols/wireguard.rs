//! WireGuard and Hiddify AmneziaWG endpoint converter.

use base64::Engine as _;
use base64::alphabet::STANDARD as STD_ALPHABET;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde_json::{Map, Number, Value};

use super::helpers::{
    insert_str, insert_string_array, insert_true, optional_int, optional_string_or_number,
    validate_dial_fields,
};
use crate::common::dial::insert_dial_fields;
use crate::common::{
    insert_if_some, optional_bool, optional_number, optional_object, optional_str,
    optional_string_array, required_str,
};
use crate::envelope::{ConvertedProxy, as_endpoint};
use crate::options::SingboxVariant;
use crate::protocols::ProtocolError;
use crate::schema_shape::{CLASH_PROXY_BASE_SHAPE, CLASH_RANGE_SHAPE, FieldShape};

const DEFAULT_ALLOWED_IPS: &[&str] = &["0.0.0.0/0", "::/0"];

const RESERVED_SHAPE: FieldShape =
    FieldShape::Union(&[FieldShape::Array(&FieldShape::Other), FieldShape::String]);

const PEER_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("server", FieldShape::String),
        ("public-key", FieldShape::String),
        ("pre-shared-key", FieldShape::String),
        ("allowed-ips", FieldShape::Array(&FieldShape::String)),
        ("reserved", RESERVED_SHAPE),
    ],
    extends: &[],
};

const AMNEZIA_WG_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("h1", CLASH_RANGE_SHAPE),
        ("h2", CLASH_RANGE_SHAPE),
        ("h3", CLASH_RANGE_SHAPE),
        ("h4", CLASH_RANGE_SHAPE),
        ("i1", FieldShape::String),
        ("i2", FieldShape::String),
        ("i3", FieldShape::String),
        ("i4", FieldShape::String),
        ("i5", FieldShape::String),
        ("header-protection-key", FieldShape::String),
        ("content-padding-addition", CLASH_RANGE_SHAPE),
        ("rekey-after-time", CLASH_RANGE_SHAPE),
        ("rekey-timeout", CLASH_RANGE_SHAPE),
        ("reject-after-time", CLASH_RANGE_SHAPE),
        ("keepalive-timeout", CLASH_RANGE_SHAPE),
        ("max-handshake-attempts", CLASH_RANGE_SHAPE),
    ],
    extends: &[],
};

/// String-preservation field shape for WireGuard and AmneziaWG Clash proxies.
pub(super) const FIELD_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("private-key", FieldShape::String),
        ("public-key", FieldShape::String),
        ("pre-shared-key", FieldShape::String),
        ("ip", FieldShape::String),
        ("ipv6", FieldShape::String),
        ("reserved", RESERVED_SHAPE),
        ("allowed-ips", FieldShape::Array(&FieldShape::String)),
        ("amnezia-wg-option", AMNEZIA_WG_SHAPE),
        ("peers", FieldShape::Array(&PEER_SHAPE)),
    ],
    extends: &[&CLASH_PROXY_BASE_SHAPE],
};

const BASE64_INDIFFERENT: GeneralPurpose = GeneralPurpose::new(
    &STD_ALPHABET,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

fn to_prefix(address: &str, bits: &str) -> String {
    if address.contains('/') {
        address.to_owned()
    } else {
        format!("{address}/{bits}")
    }
}

fn parse_reserved(map: &Map<String, Value>, path: &str) -> Result<Option<Value>, ProtocolError> {
    let Some(value) = map.get("reserved").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match value {
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                if !item.is_number() {
                    return Err(ProtocolError::field(
                        &format!("{path}.{idx}"),
                        "expected number",
                    ));
                }
                out.push(item.clone());
            }
            Ok(Some(Value::Array(out)))
        }
        Value::String(encoded) => {
            let bytes = BASE64_INDIFFERENT
                .decode(encoded.trim())
                .map_err(|err| ProtocolError::field(path, format!("invalid base64: {err}")))?;
            if bytes.is_empty() {
                return Ok(None);
            }
            Ok(Some(Value::Array(
                bytes
                    .into_iter()
                    .map(|byte| Value::Number(Number::from(byte)))
                    .collect(),
            )))
        }
        _ => Err(ProtocolError::field(
            path,
            "expected array of numbers or base64 string",
        )),
    }
}

fn default_allowed_ips() -> Vec<String> {
    DEFAULT_ALLOWED_IPS
        .iter()
        .map(|entry| (*entry).to_owned())
        .collect()
}

struct PeerSpec<'a> {
    address: Option<&'a str>,
    port: Option<Value>,
    public_key: &'a str,
    preshared_key: Option<&'a str>,
    allowed_ips: Vec<String>,
    keepalive: Option<Value>,
    reserved: Option<Value>,
}

fn build_peer_map(spec: PeerSpec<'_>, awg_mode: bool) -> Value {
    let mut peer = Map::new();
    insert_str(&mut peer, "address", spec.address);
    insert_if_some(&mut peer, "port", spec.port);
    peer.insert(
        "public_key".to_owned(),
        Value::String(spec.public_key.to_owned()),
    );
    insert_str(
        &mut peer,
        if awg_mode {
            "preshared_key"
        } else {
            "pre_shared_key"
        },
        spec.preshared_key,
    );
    insert_string_array(&mut peer, "allowed_ips", Some(spec.allowed_ips));
    insert_if_some(&mut peer, "persistent_keepalive_interval", spec.keepalive);
    insert_if_some(&mut peer, "reserved", spec.reserved);
    Value::Object(peer)
}

fn build_peers(proxy: &Map<String, Value>, awg_mode: bool) -> Result<Vec<Value>, ProtocolError> {
    if let Some(raw_peers) = proxy.get("peers").filter(|v| !v.is_null()) {
        let arr = raw_peers
            .as_array()
            .ok_or_else(|| ProtocolError::field("peers", "expected array"))?;
        if !arr.is_empty() {
            let mut peers = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let path = format!("peers.{idx}");
                let obj = item
                    .as_object()
                    .ok_or_else(|| ProtocolError::field(&path, "expected object"))?;
                let server = optional_str(obj, "server", &format!("{path}.server"))?;
                let port = optional_number(obj, "port", &format!("{path}.port"))?;
                let public_key = required_str(obj, "public-key", &format!("{path}.public-key"))?;
                let psk = optional_str(obj, "pre-shared-key", &format!("{path}.pre-shared-key"))?;
                let allowed_ips =
                    optional_string_array(obj, "allowed-ips", &format!("{path}.allowed-ips"))?
                        .unwrap_or_else(default_allowed_ips);
                let reserved = parse_reserved(obj, &format!("{path}.reserved"))?;
                peers.push(build_peer_map(
                    PeerSpec {
                        address: server,
                        port,
                        public_key,
                        preshared_key: psk,
                        allowed_ips,
                        keepalive: None,
                        reserved,
                    },
                    awg_mode,
                ));
            }
            return Ok(peers);
        }
    }

    // Single-peer form: peer fields live at the top level.
    let Some(public_key) = optional_str(proxy, "public-key", "public-key")? else {
        return Ok(Vec::new());
    };
    let server = optional_str(proxy, "server", "server")?;
    let port = optional_number(proxy, "port", "port")?;
    let psk = optional_str(proxy, "pre-shared-key", "pre-shared-key")?;
    let allowed_ips = optional_string_array(proxy, "allowed-ips", "allowed-ips")?
        .unwrap_or_else(default_allowed_ips);
    let keepalive = optional_number(proxy, "persistent-keepalive", "persistent-keepalive")?;
    let reserved = parse_reserved(proxy, "reserved")?;
    Ok(vec![build_peer_map(
        PeerSpec {
            address: server,
            port,
            public_key,
            preshared_key: psk,
            allowed_ips,
            keepalive,
            reserved,
        },
        awg_mode,
    )])
}

fn non_zero_int(value: Option<Value>) -> Option<Value> {
    value.filter(|num| num.as_f64().is_some_and(|n| n != 0.0))
}

fn non_empty_string(value: Option<&str>) -> Option<&str> {
    value.filter(|s| !s.is_empty())
}

fn non_empty_range(value: Option<Value>) -> Option<Value> {
    let val = value?;
    match val {
        Value::String(s) if !s.is_empty() => Some(Value::String(s)),
        Value::Number(num) if num.as_f64().is_some_and(|n| n != 0.0) => {
            Some(Value::String(num.to_string()))
        }
        _ => None,
    }
}

fn build_awg(
    opt: Option<&Map<String, Value>>,
) -> Result<Option<Map<String, Value>>, ProtocolError> {
    let Some(option) = opt else {
        return Ok(None);
    };
    let p = "amnezia-wg-option";
    let mut awg = Map::new();

    for key in ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"] {
        let val = optional_int(option, key, &format!("{p}.{key}"))?;
        insert_if_some(&mut awg, key, non_zero_int(val));
    }

    for (src, dst) in [("h1", "h1"), ("h2", "h2"), ("h3", "h3"), ("h4", "h4")] {
        let val = optional_string_or_number(option, src, &format!("{p}.{src}"))?;
        insert_if_some(&mut awg, dst, non_empty_range(val));
    }

    for (src, dst) in [
        ("i1", "i1"),
        ("i2", "i2"),
        ("i3", "i3"),
        ("i4", "i4"),
        ("i5", "i5"),
        ("header-protection-key", "header_protection_key"),
    ] {
        let val = optional_str(option, src, &format!("{p}.{src}"))?;
        insert_str(&mut awg, dst, non_empty_string(val));
    }

    for (src, dst) in [
        ("content-padding-addition", "content_padding_addition"),
        ("rekey-after-time", "rekey_after_time"),
        ("rekey-timeout", "rekey_timeout"),
        ("reject-after-time", "reject_after_time"),
        ("keepalive-timeout", "keepalive_timeout"),
        ("max-handshake-attempts", "max_handshake_attempts"),
    ] {
        let val = optional_string_or_number(option, src, &format!("{p}.{src}"))?;
        insert_if_some(&mut awg, dst, non_empty_range(val));
    }

    insert_true(
        &mut awg,
        "random_trailers",
        optional_bool(option, "random-trailers", &format!("{p}.random-trailers"))?,
    );
    insert_true(
        &mut awg,
        "disable_cookies",
        optional_bool(option, "disable-cookies", &format!("{p}.disable-cookies"))?,
    );

    Ok((!awg.is_empty()).then_some(awg))
}

pub(super) fn convert(
    proxy: &Map<String, Value>,
    variant: SingboxVariant,
) -> Result<ConvertedProxy, ProtocolError> {
    let name = required_str(proxy, "name", "name")?;
    optional_str(proxy, "server", "server")?;
    optional_number(proxy, "port", "port")?;
    let private_key = required_str(proxy, "private-key", "private-key")?;
    optional_str(proxy, "public-key", "public-key")?;
    optional_str(proxy, "pre-shared-key", "pre-shared-key")?;
    let ip = optional_str(proxy, "ip", "ip")?;
    let ipv6 = optional_str(proxy, "ipv6", "ipv6")?;
    let mtu = optional_number(proxy, "mtu", "mtu")?;
    optional_string_array(proxy, "allowed-ips", "allowed-ips")?;
    optional_number(proxy, "persistent-keepalive", "persistent-keepalive")?;
    let awg_opt = optional_object(proxy, "amnezia-wg-option", "amnezia-wg-option")?;
    validate_dial_fields(proxy)?;

    let mut address = Vec::new();
    if let Some(v4) = ip {
        address.push(Value::String(to_prefix(v4, "32")));
    }
    if let Some(v6) = ipv6 {
        address.push(Value::String(to_prefix(v6, "128")));
    }
    if address.is_empty() {
        return Err(ProtocolError::new(
            "a WireGuard endpoint needs \"ip\" or \"ipv6\"",
        ));
    }

    let awg = build_awg(awg_opt)?;
    let awg_mode = awg.is_some();
    let peers = build_peers(proxy, awg_mode)?;
    if peers.is_empty() {
        return Err(ProtocolError::new(
            "a WireGuard endpoint needs \"public-key\" or a \"peers\" list",
        ));
    }

    if let Some(awg_config) = awg {
        if variant == SingboxVariant::Upstream {
            return Err(ProtocolError::new(
                "sing-box does not support AmneziaWG without --variant hiddify",
            ));
        }
        let mut out = Map::new();
        out.insert("type".to_owned(), Value::String("awg".to_owned()));
        out.insert("tag".to_owned(), Value::String(name.to_owned()));
        insert_dial_fields(&mut out, proxy)?;
        out.insert("address".to_owned(), Value::Array(address));
        out.insert(
            "private_key".to_owned(),
            Value::String(private_key.to_owned()),
        );
        insert_if_some(&mut out, "mtu", mtu);
        out.insert("awg".to_owned(), Value::Object(awg_config));
        out.insert("peers".to_owned(), Value::Array(peers));
        return Ok(as_endpoint(Value::Object(out)));
    }

    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String("wireguard".to_owned()));
    out.insert("tag".to_owned(), Value::String(name.to_owned()));
    insert_dial_fields(&mut out, proxy)?;
    out.insert("address".to_owned(), Value::Array(address));
    out.insert(
        "private_key".to_owned(),
        Value::String(private_key.to_owned()),
    );
    insert_if_some(&mut out, "mtu", mtu);
    out.insert("peers".to_owned(), Value::Array(peers));
    Ok(as_endpoint(Value::Object(out)))
}
