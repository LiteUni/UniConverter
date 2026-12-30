//! Bidirectional TLS conversion between canonical IR and sing-box/Hiddify JSON objects.

use serde_json::{Map, Value};

use crate::formats::singbox_common as sb_common;
use crate::ir::{self, ClientTlsIdentity, EchOptions, RealityOptions, TlsOptions};
use crate::wire::helpers::{self, FieldError};

/// Reads a PEM field encoded as either an array of lines (sing-box standard) or a single string.
///
/// # Errors
///
/// Returns [`FieldError`] when the field is neither a string nor an array of strings.
pub(crate) fn parse_pem_lines_field(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Vec<String>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    match value {
        Value::String(s) => Ok(ir::split_pem_lines(s)),
        Value::Array(items) => {
            let mut out = Vec::new();
            for (idx, item) in items.iter().enumerate() {
                let line = item.as_str().ok_or_else(|| {
                    FieldError::field(&format!("{path}.{idx}"), "expected string")
                })?;
                out.extend(ir::split_pem_lines(line));
            }
            Ok(out)
        }
        _ => Err(FieldError::field(
            path,
            "expected string or array of strings",
        )),
    }
}

/// Parses an optional `tls` object under `key` into [`TlsOptions`].
///
/// # Errors
///
/// Returns [`FieldError`] when any TLS field is invalid or malformed.
pub(crate) fn parse_tls_opt(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<TlsOptions>, FieldError> {
    let Some(obj) = helpers::optional_object(map, key, path)? else {
        return Ok(None);
    };
    Ok(Some(parse_tls(obj, path)?))
}

fn parse_client_identity(
    obj: &Map<String, Value>,
    path: &str,
) -> Result<Option<ClientTlsIdentity>, FieldError> {
    let client_cert = parse_pem_lines_field(
        obj,
        "client_certificate",
        &format!("{path}.client_certificate"),
    )?;
    let client_key = parse_pem_lines_field(obj, "client_key", &format!("{path}.client_key"))?;
    match (client_cert.is_empty(), client_key.is_empty()) {
        (true, true) => Ok(None),
        (false, false) => Ok(Some(ClientTlsIdentity {
            certificate_pem: client_cert,
            private_key_pem: client_key,
        })),
        (false, true) => Err(FieldError::field(
            &format!("{path}.client_key"),
            "client_certificate requires client_key",
        )),
        (true, false) => Err(FieldError::field(
            &format!("{path}.client_certificate"),
            "client_key requires client_certificate",
        )),
    }
}

fn parse_reality(
    obj: &Map<String, Value>,
    path: &str,
) -> Result<Option<RealityOptions>, FieldError> {
    let Some(reality_obj) = helpers::optional_object(obj, "reality", &format!("{path}.reality"))?
    else {
        return Ok(None);
    };
    if helpers::optional_bool(reality_obj, "enabled", &format!("{path}.reality.enabled"))?
        != Some(true)
    {
        return Ok(None);
    }
    let public_key = helpers::required_str(
        reality_obj,
        "public_key",
        &format!("{path}.reality.public_key"),
    )?
    .to_owned();
    let short_id =
        helpers::optional_str(reality_obj, "short_id", &format!("{path}.reality.short_id"))?
            .map(str::to_owned);
    Ok(Some(RealityOptions {
        public_key,
        short_id,
        spider_x: None,
    }))
}

fn parse_ech(obj: &Map<String, Value>, path: &str) -> Result<Option<EchOptions>, FieldError> {
    let Some(ech_obj) = helpers::optional_object(obj, "ech", &format!("{path}.ech"))? else {
        return Ok(None);
    };
    if helpers::optional_bool(ech_obj, "enabled", &format!("{path}.ech.enabled"))? != Some(true) {
        return Ok(None);
    }
    let config_lines = parse_pem_lines_field(ech_obj, "config", &format!("{path}.ech.config"))?;
    let config_base64 = if config_lines.is_empty() {
        None
    } else {
        Some(ir::ech_pem_lines_to_base64(&config_lines).ok_or_else(|| {
            FieldError::field(&format!("{path}.ech.config"), "invalid ECH PEM config")
        })?)
    };
    let query_server_name = helpers::optional_str(
        ech_obj,
        "query_server_name",
        &format!("{path}.ech.query_server_name"),
    )?
    .map(str::to_owned);
    Ok(Some(EchOptions {
        config_base64,
        query_server_name,
    }))
}

/// Parses a sing-box/Hiddify `tls` JSON object into [`TlsOptions`].
///
/// # Errors
///
/// Returns [`FieldError`] when any TLS subfield has an invalid type or invalid digest/PEM payload.
pub(crate) fn parse_tls(obj: &Map<String, Value>, path: &str) -> Result<TlsOptions, FieldError> {
    let enabled =
        helpers::optional_bool(obj, "enabled", &format!("{path}.enabled"))?.unwrap_or(false);
    let server_name = helpers::optional_str(obj, "server_name", &format!("{path}.server_name"))?
        .map(str::to_owned);
    let insecure =
        helpers::optional_bool(obj, "insecure", &format!("{path}.insecure"))?.unwrap_or(false);
    let alpn =
        helpers::optional_string_array(obj, "alpn", &format!("{path}.alpn"))?.unwrap_or_default();

    let mut pinned_cert_sha256 = Vec::new();
    if let Some(pins) = helpers::optional_string_array(
        obj,
        "certificate_sha256",
        &format!("{path}.certificate_sha256"),
    )? {
        pinned_cert_sha256.reserve(pins.len());
        for (idx, encoded) in pins.iter().enumerate() {
            let digest = ir::parse_sha256_base64(encoded).ok_or_else(|| {
                FieldError::field(
                    &format!("{path}.certificate_sha256.{idx}"),
                    "expected base64-encoded 32-byte SHA-256 digest",
                )
            })?;
            pinned_cert_sha256.push(digest);
        }
    }

    let client_identity = parse_client_identity(obj, path)?;
    let ca_certificate_pem =
        parse_pem_lines_field(obj, "certificate", &format!("{path}.certificate"))?;

    let utls_fingerprint = if let Some(utls_obj) =
        helpers::optional_object(obj, "utls", &format!("{path}.utls"))?
        && helpers::optional_bool(utls_obj, "enabled", &format!("{path}.utls.enabled"))?
            == Some(true)
    {
        helpers::optional_str(utls_obj, "fingerprint", &format!("{path}.utls.fingerprint"))?
            .map(str::to_owned)
    } else {
        None
    };

    Ok(TlsOptions {
        enabled,
        server_name,
        insecure,
        alpn,
        pinned_cert_sha256,
        client_identity,
        ca_certificate_pem,
        utls_fingerprint,
        reality: parse_reality(obj, path)?,
        ech: parse_ech(obj, path)?,
    })
}

/// Serializes [`TlsOptions`] into a sing-box/Hiddify `tls` JSON object.
pub(crate) fn emit_tls(opts: &TlsOptions) -> Value {
    let mut out = Map::new();
    out.insert("enabled".to_owned(), Value::Bool(opts.enabled));

    sb_common::insert_str(&mut out, "server_name", opts.server_name.as_deref());
    if opts.insecure {
        out.insert("insecure".to_owned(), Value::Bool(true));
    }
    sb_common::insert_string_array(&mut out, "alpn", &opts.alpn);

    if !opts.pinned_cert_sha256.is_empty() {
        let pins = opts
            .pinned_cert_sha256
            .iter()
            .map(|digest| Value::String(ir::format_sha256_base64(digest)))
            .collect();
        out.insert("certificate_sha256".to_owned(), Value::Array(pins));
    }

    if let Some(identity) = &opts.client_identity
        && !identity.certificate_pem.is_empty()
        && !identity.private_key_pem.is_empty()
    {
        sb_common::insert_string_array(&mut out, "client_certificate", &identity.certificate_pem);
        sb_common::insert_string_array(&mut out, "client_key", &identity.private_key_pem);
    }

    sb_common::insert_string_array(&mut out, "certificate", &opts.ca_certificate_pem);

    if let Some(reality) = &opts.reality {
        let mut reality_out = Map::new();
        reality_out.insert("enabled".to_owned(), Value::Bool(true));
        reality_out.insert(
            "public_key".to_owned(),
            Value::String(reality.public_key.clone()),
        );
        sb_common::insert_str(&mut reality_out, "short_id", reality.short_id.as_deref());
        out.insert("reality".to_owned(), Value::Object(reality_out));
    }

    if let Some(ech) = &opts.ech {
        let mut ech_out = Map::new();
        ech_out.insert("enabled".to_owned(), Value::Bool(true));
        if let Some(config_b64) = ech.config_base64.as_deref()
            && let Some(lines) = ir::ech_base64_to_pem_lines(config_b64)
        {
            sb_common::insert_string_array(&mut ech_out, "config", &lines);
        }
        sb_common::insert_str(
            &mut ech_out,
            "query_server_name",
            ech.query_server_name.as_deref(),
        );
        out.insert("ech".to_owned(), Value::Object(ech_out));
    }

    if let Some(fingerprint) = opts.utls_fingerprint.as_deref() {
        let mut utls_out = Map::new();
        utls_out.insert("enabled".to_owned(), Value::Bool(true));
        utls_out.insert(
            "fingerprint".to_owned(),
            Value::String(fingerprint.to_owned()),
        );
        out.insert("utls".to_owned(), Value::Object(utls_out));
    }

    Value::Object(out)
}
