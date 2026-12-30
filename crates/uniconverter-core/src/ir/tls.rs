//! Canonical TLS configuration and bidirectional certificate, fingerprint, and ECH helpers.

use crate::wire::base64_text;

/// Opening PEM boundary marker for an ECH configuration list.
pub const ECH_PEM_BEGIN: &str = "-----BEGIN ECH CONFIGS-----";

/// Closing PEM boundary marker for an ECH configuration list.
pub const ECH_PEM_END: &str = "-----END ECH CONFIGS-----";

/// Maximum Base64 payload bytes accepted when decoding a 32-byte SHA-256 digest.
const MAX_SHA256_BASE64_OUTPUT: usize = 64;

/// Mutual-TLS client certificate and private key pair in PEM line form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientTlsIdentity {
    /// Non-blank lines of the client certificate PEM block.
    pub certificate_pem: Vec<String>,
    /// Non-blank lines of the client private key PEM block.
    pub private_key_pem: Vec<String>,
}

/// REALITY handshake configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityOptions {
    /// Server X25519 public key encoded in `Base64URL`.
    pub public_key: String,
    /// Optional hex-encoded short ID.
    pub short_id: Option<String>,
    /// Optional spider path hint used by Xray and Clash clients.
    pub spider_x: Option<String>,
}

/// Encrypted `ClientHello` (ECH) client configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EchOptions {
    /// Bare Base64-encoded `ECHConfigList` without PEM markers.
    pub config_base64: Option<String>,
    /// Optional DNS query name used to discover ECH configs.
    pub query_server_name: Option<String>,
}

/// Canonical TLS parameters shared across proxy protocols and transports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsOptions {
    /// Whether TLS is enabled on this connection.
    pub enabled: bool,
    /// Server Name Indication (SNI) hostname override.
    pub server_name: Option<String>,
    /// Whether server certificate verification is disabled.
    pub insecure: bool,
    /// Ordered ALPN protocol identifiers.
    pub alpn: Vec<String>,
    /// SHA-256 certificate pin digests in raw 32-byte form.
    pub pinned_cert_sha256: Vec<[u8; 32]>,
    /// Optional mutual-TLS client certificate and private key.
    pub client_identity: Option<ClientTlsIdentity>,
    /// Optional custom CA certificate chain as non-blank PEM lines.
    pub ca_certificate_pem: Vec<String>,
    /// Optional uTLS `ClientHello` fingerprint name (such as `"chrome"`).
    pub utls_fingerprint: Option<String>,
    /// Optional REALITY handshake configuration.
    pub reality: Option<RealityOptions>,
    /// Optional ECH configuration.
    pub ech: Option<EchOptions>,
}

/// Parses a 32-byte SHA-256 digest from hexadecimal text with optional `:` pair separators.
///
/// Accepts upper or lower hex digits and surrounding whitespace. Returns `None` for any value
/// that does not decode to exactly 32 bytes (such as uTLS browser names or Base64 digests).
#[must_use]
pub fn parse_sha256_hex(fingerprint: &str) -> Option<[u8; 32]> {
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
        if pair < 31 && bytes.get(pos) == Some(&b':') {
            pos += 1;
        }
    }
    if pos != bytes.len() {
        return None;
    }

    let mut digest = [0_u8; 32];
    base16ct::mixed::decode(hex, &mut digest).ok()?;
    Some(digest)
}

/// Formats a 32-byte SHA-256 digest as lowercase hexadecimal without separators.
#[must_use]
pub fn format_sha256_hex(digest: &[u8; 32]) -> String {
    base16ct::lower::encode_string(digest)
}

/// Formats a 32-byte SHA-256 digest as colon-separated lowercase hexadecimal pairs.
#[must_use]
pub fn format_sha256_hex_colons(digest: &[u8; 32]) -> String {
    let hex = format_sha256_hex(digest);
    let mut out = String::with_capacity(95);
    for (idx, chunk) in hex.as_bytes().chunks(2).enumerate() {
        if idx > 0 {
            out.push(':');
        }
        if let Ok(pair) = std::str::from_utf8(chunk) {
            out.push_str(pair);
        }
    }
    out
}

/// Parses a 32-byte SHA-256 digest from standard Base64 (padding-indifferent).
#[must_use]
pub fn parse_sha256_base64(encoded: &str) -> Option<[u8; 32]> {
    let bytes = base64_text::decode_standard_exact(encoded, MAX_SHA256_BASE64_OUTPUT).ok()?;
    bytes.try_into().ok()
}

/// Formats a 32-byte SHA-256 digest as standard padded Base64.
#[must_use]
pub fn format_sha256_base64(digest: &[u8; 32]) -> String {
    base64_text::encode_standard(digest)
}

/// Splits a PEM document into non-blank lines with any trailing `\r` removed.
#[must_use]
pub fn split_pem_lines(pem: &str) -> Vec<String> {
    pem.split('\n')
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| !line.trim().is_empty())
        .map(str::to_owned)
        .collect()
}

/// Joins non-blank PEM lines with `\n`, returning `None` when no non-blank lines exist.
#[must_use]
pub fn join_pem_lines(lines: &[String]) -> Option<String> {
    let filtered: Vec<&str> = lines
        .iter()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| !line.trim().is_empty())
        .collect();
    (!filtered.is_empty()).then(|| filtered.join("\n"))
}

/// Wraps a bare Base64 ECH config list into PEM lines expected by sing-box and Hiddify.
#[must_use]
pub fn ech_base64_to_pem_lines(config_base64: &str) -> Option<Vec<String>> {
    let trimmed = config_base64.trim();
    (!trimmed.is_empty()).then(|| {
        vec![
            ECH_PEM_BEGIN.to_owned(),
            trimmed.to_owned(),
            ECH_PEM_END.to_owned(),
        ]
    })
}

/// Extracts bare Base64 ECH config text from PEM lines or raw Base64 lines.
///
/// When `-----BEGIN ECH CONFIGS-----` is present, lines are collected strictly up to the
/// matching `-----END ECH CONFIGS-----` marker; returns `None` when the closing marker or
/// payload body is missing.
#[must_use]
pub fn ech_pem_lines_to_base64(lines: &[String]) -> Option<String> {
    let trimmed: Vec<&str> = lines
        .iter()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .collect();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(begin_idx) = trimmed.iter().position(|line| *line == ECH_PEM_BEGIN) {
        let rest = &trimmed[begin_idx + 1..];
        let end_idx = rest.iter().position(|line| *line == ECH_PEM_END)?;
        let body = rest[..end_idx].concat();
        return (!body.is_empty()).then_some(body);
    }

    let body = trimmed.concat();
    (!body.is_empty()).then_some(body)
}

/// Extracts bare Base64 ECH config text from a single PEM string or bare Base64 value.
#[must_use]
pub fn ech_pem_to_base64(pem: &str) -> Option<String> {
    let lines = split_pem_lines(pem);
    ech_pem_lines_to_base64(&lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX_UPPER: &str = "7EA15B96CE1E4D4C76CBF48EE86EA7CCA09653BE4E982C054C56DA347B0B9738";
    const HEX_LOWER: &str = "7ea15b96ce1e4d4c76cbf48ee86ea7cca09653be4e982c054c56da347b0b9738";
    const HEX_COLONS: &str = "7e:a1:5b:96:ce:1e:4d:4c:76:cb:f4:8e:e8:6e:a7:cc:a0:96:53:be:4e:98:2c:05:4c:56:da:34:7b:0b:97:38";
    const DIGEST_B64: &str = "fqFbls4eTUx2y/SO6G6nzKCWU75OmCwFTFbaNHsLlzg=";

    #[test]
    fn sha256_round_trips_hex_colons_and_base64() {
        let digest = parse_sha256_hex(HEX_UPPER).unwrap();
        assert_eq!(parse_sha256_hex(HEX_LOWER), Some(digest));
        assert_eq!(parse_sha256_hex(&HEX_COLONS.to_uppercase()), Some(digest));
        assert_eq!(parse_sha256_hex(&format!("  {HEX_COLONS}  ")), Some(digest));
        assert_eq!(format_sha256_hex(&digest), HEX_LOWER);
        assert_eq!(format_sha256_hex_colons(&digest), HEX_COLONS);
        assert_eq!(format_sha256_base64(&digest), DIGEST_B64);
        assert_eq!(parse_sha256_base64(DIGEST_B64), Some(digest));
        assert_eq!(
            parse_sha256_base64(DIGEST_B64.trim_end_matches('=')),
            Some(digest)
        );
    }

    #[test]
    fn sha256_rejects_invalid_inputs() {
        for bad_hex in [
            "chrome",
            "7EA15B96",
            &format!("{HEX_UPPER}AA"),
            &format!("{HEX_UPPER}:"),
            &HEX_UPPER.replace("7E", "ZZ"),
            DIGEST_B64,
        ] {
            assert_eq!(parse_sha256_hex(bad_hex), None, "input={bad_hex}");
        }
        assert_eq!(parse_sha256_base64("AAAA"), None);
        assert_eq!(parse_sha256_base64("not!base64"), None);
    }

    #[test]
    fn pem_and_ech_round_trip() {
        let pem = "-----BEGIN CERTIFICATE-----\r\nline1\n\nline2\n-----END CERTIFICATE-----\n";
        let lines = split_pem_lines(pem);
        assert_eq!(
            lines,
            vec![
                "-----BEGIN CERTIFICATE-----",
                "line1",
                "line2",
                "-----END CERTIFICATE-----",
            ]
        );
        assert_eq!(
            join_pem_lines(&lines).as_deref(),
            Some("-----BEGIN CERTIFICATE-----\nline1\nline2\n-----END CERTIFICATE-----")
        );
        assert_eq!(join_pem_lines(&[]), None);

        let ech_lines = ech_base64_to_pem_lines(" AEX+DQ== ").unwrap();
        assert_eq!(ech_lines, vec![ECH_PEM_BEGIN, "AEX+DQ==", ECH_PEM_END]);
        assert_eq!(
            ech_pem_lines_to_base64(&ech_lines).as_deref(),
            Some("AEX+DQ==")
        );
        assert_eq!(
            ech_pem_to_base64(&ech_lines.join("\n")).as_deref(),
            Some("AEX+DQ==")
        );
        assert_eq!(
            ech_pem_lines_to_base64(&[ECH_PEM_BEGIN.to_owned(), "AEX+DQ==".to_owned()]),
            None
        );
        assert_eq!(
            ech_pem_lines_to_base64(&[ECH_PEM_BEGIN.to_owned(), ECH_PEM_END.to_owned()]),
            None
        );
        assert_eq!(ech_pem_to_base64("AEX+DQ==").as_deref(), Some("AEX+DQ=="));
    }
}
