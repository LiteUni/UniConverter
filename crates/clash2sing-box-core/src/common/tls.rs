//! Shared TLS conversion, certificate SHA-256 pinning, and ECH PEM wrapping.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};

use super::{
    CommonError, insert_if_some, optional_bool, optional_object, optional_str,
    optional_string_array, required_bool, required_str,
};

/// Splits a PEM string into non-blank lines as expected by sing-box.
#[must_use]
pub fn split_pem(pem: &str) -> Option<Vec<String>> {
    let lines: Vec<String> = pem
        .split('\n')
        .filter(|line| !line.trim().is_empty())
        .map(str::to_owned)
        .collect();
    (!lines.is_empty()).then_some(lines)
}

/// Converts a mihomo SHA-256 certificate fingerprint (hex, optional colons) to sing-box base64.
///
/// Returns `None` for any value that is not a 32-byte hex digest, such as a uTLS browser name or
/// truncated hash.
#[must_use]
pub fn certificate_sha256(fingerprint: &str) -> Option<Vec<String>> {
    let bytes = fingerprint.trim().as_bytes();
    let mut hex = [0_u8; 64];
    let mut pos = 0_usize;

    for pair in 0..32_usize {
        let first = *bytes.get(pos)?;
        let second = *bytes.get(pos + 1)?;
        if !first.is_ascii_hexdigit() || !second.is_ascii_hexdigit() {
            return None;
        }
        hex[pair * 2] = first;
        hex[pair * 2 + 1] = second;
        pos += 2;
        if bytes.get(pos) == Some(&b':') {
            pos += 1;
        }
    }
    if pos != bytes.len() {
        return None;
    }

    let mut digest = [0_u8; 32];
    base16ct::mixed::decode(hex, &mut digest).ok()?;
    Some(vec![STANDARD.encode(digest)])
}

/// Wraps a bare base64 ECH config list in PEM markers for sing-box.
#[must_use]
pub fn ech_config_pem(config: &str) -> Option<Vec<String>> {
    let trimmed = config.trim();
    (!trimmed.is_empty()).then(|| {
        vec![
            "-----BEGIN ECH CONFIGS-----".to_owned(),
            trimmed.to_owned(),
            "-----END ECH CONFIGS-----".to_owned(),
        ]
    })
}

fn string_vec_to_value(items: Vec<String>) -> Value {
    Value::Array(items.into_iter().map(Value::String).collect())
}

/// Builds a sing-box TLS object from a Clash proxy map.
///
/// `certificate` and `private-key` are the client half of mutual TLS; sing-box rejects a lone
/// half, so both are omitted unless both contain non-empty PEM lines.
///
/// # Errors
///
/// Returns [`CommonError`] when any TLS field has an invalid type or missing required subfield.
pub fn convert_tls(proxy: &Map<String, Value>) -> Result<Value, CommonError> {
    let mut out = Map::new();
    out.insert("enabled".to_owned(), Value::Bool(true));

    // `sni` takes precedence over the deprecated `servername`.
    let sni = optional_str(proxy, "sni", "sni")?;
    let servername = optional_str(proxy, "servername", "servername")?;
    insert_if_some(
        &mut out,
        "server_name",
        sni.or(servername).map(|s| Value::String(s.to_owned())),
    );

    if optional_bool(proxy, "skip-cert-verify", "skip-cert-verify")? == Some(true) {
        out.insert("insecure".to_owned(), Value::Bool(true));
    }

    insert_if_some(
        &mut out,
        "alpn",
        optional_string_array(proxy, "alpn", "alpn")?.map(string_vec_to_value),
    );

    if let Some(fingerprint) = optional_str(proxy, "fingerprint", "fingerprint")?
        && let Some(encoded) = certificate_sha256(fingerprint)
    {
        out.insert(
            "certificate_sha256".to_owned(),
            string_vec_to_value(encoded),
        );
    }

    let client_cert = optional_str(proxy, "certificate", "certificate")?.and_then(split_pem);
    let client_key = optional_str(proxy, "private-key", "private-key")?.and_then(split_pem);
    if let (Some(cert), Some(key)) = (client_cert, client_key) {
        out.insert("client_certificate".to_owned(), string_vec_to_value(cert));
        out.insert("client_key".to_owned(), string_vec_to_value(key));
    }

    if let Some(reality_opts) = optional_object(proxy, "reality-opts", "reality-opts")? {
        let public_key = required_str(reality_opts, "public-key", "reality-opts.public-key")?;
        let mut reality = Map::new();
        reality.insert("enabled".to_owned(), Value::Bool(true));
        reality.insert(
            "public_key".to_owned(),
            Value::String(public_key.to_owned()),
        );
        insert_if_some(
            &mut reality,
            "short_id",
            optional_str(reality_opts, "short-id", "reality-opts.short-id")?
                .map(|s| Value::String(s.to_owned())),
        );
        out.insert("reality".to_owned(), Value::Object(reality));
    }

    if let Some(ech_opts) = optional_object(proxy, "ech-opts", "ech-opts")? {
        let enable = required_bool(ech_opts, "enable", "ech-opts.enable")?;
        let config = optional_str(ech_opts, "config", "ech-opts.config")?;
        if enable {
            let mut ech = Map::new();
            ech.insert("enabled".to_owned(), Value::Bool(true));
            insert_if_some(
                &mut ech,
                "config",
                config.and_then(ech_config_pem).map(string_vec_to_value),
            );
            out.insert("ech".to_owned(), Value::Object(ech));
        }
    }

    if let Some(client_fp) = optional_str(proxy, "client-fingerprint", "client-fingerprint")? {
        let mut utls = Map::new();
        utls.insert("enabled".to_owned(), Value::Bool(true));
        utls.insert(
            "fingerprint".to_owned(),
            Value::String(client_fp.to_owned()),
        );
        out.insert("utls".to_owned(), Value::Object(utls));
    }

    Ok(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const HEX: &str = "7EA15B96CE1E4D4C76CBF48EE86EA7CCA09653BE4E982C054C56DA347B0B9738";
    const COLONS: &str = "7E:A1:5B:96:CE:1E:4D:4C:76:CB:F4:8E:E8:6E:A7:CC:A0:96:53:BE:4E:98:2C:05:4C:56:DA:34:7B:0B:97:38";
    const BASE64: &str = "fqFbls4eTUx2y/SO6G6nzKCWU75OmCwFTFbaNHsLlzg=";

    fn object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            other => panic!("expected object, got {other}"),
        }
    }

    #[test]
    fn encodes_valid_sha256_fingerprints() {
        for input in [HEX, COLONS, &HEX.to_lowercase(), &format!("  {HEX}  ")] {
            assert_eq!(certificate_sha256(input), Some(vec![BASE64.to_owned()]));
        }
    }

    #[test]
    fn rejects_invalid_sha256_fingerprints() {
        for input in [
            "chrome",
            "7EA15B96",
            &format!("{HEX}AA"),
            &HEX.replace("7E", "ZZ"),
            BASE64,
        ] {
            assert_eq!(certificate_sha256(input), None);
        }
    }

    #[test]
    fn converts_full_tls_options() {
        let proxy = object(json!({
            "sni": "sni.example.com",
            "servername": "deprecated.example.com",
            "skip-cert-verify": true,
            "alpn": ["h2"],
            "fingerprint": HEX,
            "client-fingerprint": "chrome",
            "certificate": "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
            "private-key": "-----BEGIN PRIVATE KEY-----\nxyz\n-----END PRIVATE KEY-----",
            "ech-opts": { "enable": true, "config": "AEX+DQ==" },
            "reality-opts": { "public-key": "pk", "short-id": "ab" },
        }));
        assert_eq!(
            convert_tls(&proxy).unwrap(),
            json!({
                "enabled": true,
                "server_name": "sni.example.com",
                "insecure": true,
                "alpn": ["h2"],
                "certificate_sha256": [BASE64],
                "client_certificate": ["-----BEGIN CERTIFICATE-----", "abc", "-----END CERTIFICATE-----"],
                "client_key": ["-----BEGIN PRIVATE KEY-----", "xyz", "-----END PRIVATE KEY-----"],
                "reality": { "enabled": true, "public_key": "pk", "short_id": "ab" },
                "ech": {
                    "enabled": true,
                    "config": ["-----BEGIN ECH CONFIGS-----", "AEX+DQ==", "-----END ECH CONFIGS-----"],
                },
                "utls": { "enabled": true, "fingerprint": "chrome" },
            })
        );
    }

    #[test]
    fn omits_half_of_mutual_tls_pair() {
        let cert_only = convert_tls(&object(json!({ "certificate": "cert" }))).unwrap();
        let key_only = convert_tls(&object(json!({ "private-key": "key" }))).unwrap();
        assert_eq!(cert_only, json!({ "enabled": true }));
        assert_eq!(key_only, json!({ "enabled": true }));
    }
}
