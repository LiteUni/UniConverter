//! Hiddify Sudoku protocol converter.

use serde_json::{Map, Value};

use super::helpers::{
    insert_bool, insert_str, optional_enum_str, optional_int_in_range, required_min_len_str,
    required_number, validate_dial_fields, validate_tls_fields,
};
use crate::common::dial::insert_dial_fields;
use crate::common::tls::convert_tls;
use crate::common::{
    insert_if_some, optional_bool, optional_object, optional_str, optional_string_array,
    required_str,
};
use crate::envelope::{ConvertedProxy, as_outbound};
use crate::protocols::ProtocolError;
use crate::schema_shape::{CLASH_PROXY_BASE_TLS_SHAPE, FieldShape};

const AEAD_METHODS: &[&str] = &["chacha20-poly1305", "aes-128-gcm", "none"];
const TABLE_TYPES: &[&str] = &[
    "prefer_ascii",
    "prefer_entropy",
    "up_ascii_down_entropy",
    "up_entropy_down_ascii",
];
const HTTP_MASK_MODES: &[&str] = &["legacy", "stream", "poll", "auto", "ws"];
const MULTIPLEX_MODES: &[&str] = &["off", "auto", "on"];

const HTTPMASK_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("mode", FieldShape::String),
        ("host", FieldShape::String),
        ("path-root", FieldShape::String),
        ("multiplex", FieldShape::String),
    ],
    extends: &[],
};

/// String-preservation field shape for Sudoku Clash proxies.
pub(super) const FIELD_SHAPE: FieldShape = FieldShape::Object {
    fields: &[
        ("type", FieldShape::String),
        ("key", FieldShape::String),
        ("aead-method", FieldShape::String),
        ("table-type", FieldShape::String),
        ("custom-table", FieldShape::String),
        ("custom-tables", FieldShape::Array(&FieldShape::String)),
        ("multiplex", FieldShape::String),
        ("http-mask-multiplex", FieldShape::String),
        ("http-mask-mode", FieldShape::String),
        ("http-mask-host", FieldShape::String),
        ("path-root", FieldShape::String),
        ("httpmask", HTTPMASK_SHAPE),
    ],
    extends: &[&CLASH_PROXY_BASE_TLS_SHAPE],
};

struct HttpMaskFields<'a> {
    nested: Option<&'a Map<String, Value>>,
    flat_http_mask: Option<bool>,
    flat_mode: Option<&'a str>,
    flat_tls: Option<bool>,
    flat_host: Option<&'a str>,
    flat_path_root: Option<&'a str>,
}

struct NestedHttpMask<'a> {
    disable: Option<bool>,
    mode: Option<&'a str>,
    tls: Option<bool>,
    host: Option<&'a str>,
    path_root: Option<&'a str>,
}

fn parse_nested_http_mask(
    nested: Option<&Map<String, Value>>,
) -> Result<NestedHttpMask<'_>, ProtocolError> {
    let Some(hm) = nested else {
        return Ok(NestedHttpMask {
            disable: None,
            mode: None,
            tls: None,
            host: None,
            path_root: None,
        });
    };
    Ok(NestedHttpMask {
        disable: optional_bool(hm, "disable", "httpmask.disable")?,
        mode: optional_enum_str(hm, "mode", "httpmask.mode", HTTP_MASK_MODES)?,
        tls: optional_bool(hm, "tls", "httpmask.tls")?,
        host: optional_str(hm, "host", "httpmask.host")?,
        path_root: optional_str(hm, "path-root", "httpmask.path-root")?,
    })
}

fn build_http_mask(
    proxy: &Map<String, Value>,
    fields: &HttpMaskFields<'_>,
) -> Result<Option<Value>, ProtocolError> {
    let nested = parse_nested_http_mask(fields.nested)?;

    let mask_enabled = if fields.nested.is_some() {
        nested.disable != Some(true)
    } else {
        fields.flat_http_mask.unwrap_or(true)
    };
    if !mask_enabled {
        // Omitting `http_mask` leaves the legacy mask enabled in Hiddify sing-box.
        let mut mask = Map::new();
        mask.insert("enabled".to_owned(), Value::Bool(false));
        return Ok(Some(Value::Object(mask)));
    }

    let mode = nested.mode.or(fields.flat_mode);
    let tls_enabled = if fields.nested.is_some() {
        nested.tls == Some(true)
    } else {
        fields.flat_tls == Some(true)
    };
    let host = if fields.nested.is_some() {
        nested.host
    } else {
        fields.flat_host
    };
    let path_root = nested
        .path_root
        .or(fields.flat_path_root)
        .map(str::trim)
        .filter(|value| !value.is_empty());

    if mode.is_none()
        && host.is_none()
        && path_root.is_none()
        && !tls_enabled
        && fields.flat_http_mask != Some(true)
        && fields.nested.is_none()
    {
        return Ok(None);
    }

    let mut mask = Map::new();
    mask.insert("enabled".to_owned(), Value::Bool(true));
    insert_str(&mut mask, "mode", mode);
    insert_str(&mut mask, "host", host);
    insert_str(&mut mask, "path_root", path_root);
    if tls_enabled {
        mask.insert("tls".to_owned(), convert_tls(proxy)?);
    }
    Ok(Some(Value::Object(mask)))
}

pub(super) fn convert(proxy: &Map<String, Value>) -> Result<ConvertedProxy, ProtocolError> {
    let name = required_str(proxy, "name", "name")?;
    let server = required_str(proxy, "server", "server")?;
    let port = required_number(proxy, "port", "port")?;
    validate_dial_fields(proxy)?;
    validate_tls_fields(proxy)?;

    let key = required_min_len_str(proxy, "key", "key", 1)?;
    let aead_method = optional_enum_str(proxy, "aead-method", "aead-method", AEAD_METHODS)?;
    let padding_min = optional_int_in_range(proxy, "padding-min", "padding-min", 0, 100)?;
    let padding_max = optional_int_in_range(proxy, "padding-max", "padding-max", 0, 100)?;
    let table_type = optional_enum_str(proxy, "table-type", "table-type", TABLE_TYPES)?;
    let enable_pure_downlink =
        optional_bool(proxy, "enable-pure-downlink", "enable-pure-downlink")?;
    let custom_table = optional_str(proxy, "custom-table", "custom-table")?;
    let custom_tables = optional_string_array(proxy, "custom-tables", "custom-tables")?;
    let flat_multiplex = optional_enum_str(proxy, "multiplex", "multiplex", MULTIPLEX_MODES)?;
    let flat_mask_multiplex = optional_enum_str(
        proxy,
        "http-mask-multiplex",
        "http-mask-multiplex",
        MULTIPLEX_MODES,
    )?;
    let nested = optional_object(proxy, "httpmask", "httpmask")?;
    let http_mask_fields = HttpMaskFields {
        nested,
        flat_http_mask: optional_bool(proxy, "http-mask", "http-mask")?,
        flat_mode: optional_enum_str(proxy, "http-mask-mode", "http-mask-mode", HTTP_MASK_MODES)?,
        flat_tls: optional_bool(proxy, "http-mask-tls", "http-mask-tls")?,
        flat_host: optional_str(proxy, "http-mask-host", "http-mask-host")?,
        flat_path_root: optional_str(proxy, "path-root", "path-root")?,
    };
    let http_mask = build_http_mask(proxy, &http_mask_fields)?;
    let nested_multiplex = nested
        .map(|hm| optional_enum_str(hm, "multiplex", "httpmask.multiplex", MULTIPLEX_MODES))
        .transpose()?
        .flatten();
    let multiplex = nested_multiplex.or(flat_mask_multiplex).or(flat_multiplex);

    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String("sudoku".to_owned()));
    out.insert("tag".to_owned(), Value::String(name.to_owned()));
    out.insert("server".to_owned(), Value::String(server.to_owned()));
    out.insert("server_port".to_owned(), port);
    insert_dial_fields(&mut out, proxy)?;
    out.insert("key".to_owned(), Value::String(key.to_owned()));
    insert_str(&mut out, "aead_method", aead_method);
    insert_if_some(&mut out, "padding_min", padding_min);
    insert_if_some(&mut out, "padding_max", padding_max);
    insert_str(&mut out, "table_type", table_type);
    insert_bool(&mut out, "enable_pure_downlink", enable_pure_downlink);
    insert_str(&mut out, "custom_table", custom_table);
    insert_if_some(
        &mut out,
        "custom_tables",
        custom_tables.map(|items| Value::Array(items.into_iter().map(Value::String).collect())),
    );
    insert_str(&mut out, "multiplex", multiplex);
    insert_if_some(&mut out, "http_mask", http_mask);

    Ok(as_outbound(Value::Object(out)))
}
