//! Size-bounded Base64 decoding and encoding across standard and URL-safe alphabets.

use std::borrow::Cow;

use base64::Engine as _;
use base64::alphabet::{STANDARD as STD_ALPHABET, URL_SAFE as URL_SAFE_ALPHABET};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use thiserror::Error;

/// Default maximum decoded payload size (16 MiB) preventing Base64 amplification `DoS`.
pub const MAX_BASE64_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

const STANDARD_INDIFFERENT: GeneralPurpose = GeneralPurpose::new(
    &STD_ALPHABET,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

const URL_SAFE_INDIFFERENT: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE_ALPHABET,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

const STANDARD_PADDED: GeneralPurpose = GeneralPurpose::new(
    &STD_ALPHABET,
    GeneralPurposeConfig::new().with_encode_padding(true),
);

const URL_SAFE_NO_PAD: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE_ALPHABET,
    GeneralPurposeConfig::new().with_encode_padding(false),
);

/// Error returned when bounded Base64 decoding fails.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Base64Error {
    /// Decoded output would exceed the configured byte cap.
    #[error("base64 payload exceeds maximum size of {max_bytes} bytes")]
    TooLarge {
        /// Configured decoded byte limit.
        max_bytes: usize,
    },
    /// Input contains invalid Base64 characters, padding, or length.
    #[error("invalid base64: {0}")]
    InvalidEncoding(String),
    /// Decoded bytes are not valid UTF-8.
    #[error("decoded base64 payload is not valid UTF-8")]
    InvalidUtf8,
}

struct PreparedBase64<'a> {
    bytes: Cow<'a, [u8]>,
    uses_url_safe: bool,
}

const fn is_base64_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_' | b'=')
}

fn prepare_base64(input: &str, max_output_bytes: usize) -> Result<PreparedBase64<'_>, Base64Error> {
    // Reject invalid bytes and oversized payloads before allocating a compacted buffer.
    let max_encoded = max_output_bytes.div_ceil(3).saturating_mul(4);
    let raw = input.as_bytes();
    let mut non_ws_count = 0_usize;
    let mut has_whitespace = false;
    let mut uses_url_safe = false;

    for &byte in raw {
        if byte.is_ascii_whitespace() {
            has_whitespace = true;
            continue;
        }
        if !is_base64_byte(byte) {
            return Err(Base64Error::InvalidEncoding(
                "unexpected character in base64 input".to_owned(),
            ));
        }
        if non_ws_count >= max_encoded {
            return Err(Base64Error::TooLarge {
                max_bytes: max_output_bytes,
            });
        }
        if matches!(byte, b'-' | b'_') {
            uses_url_safe = true;
        }
        non_ws_count += 1;
    }

    let bytes = if has_whitespace {
        let mut compact = Vec::with_capacity(non_ws_count);
        for &byte in raw {
            if !byte.is_ascii_whitespace() {
                compact.push(byte);
            }
        }
        Cow::Owned(compact)
    } else {
        Cow::Borrowed(raw)
    };

    Ok(PreparedBase64 {
        bytes,
        uses_url_safe,
    })
}

fn decode_with_engine(
    engine: &GeneralPurpose,
    compact: &[u8],
    max_output_bytes: usize,
) -> Result<Vec<u8>, Base64Error> {
    let bytes = engine
        .decode(compact)
        .map_err(|err| Base64Error::InvalidEncoding(err.to_string()))?;
    if bytes.len() > max_output_bytes {
        return Err(Base64Error::TooLarge {
            max_bytes: max_output_bytes,
        });
    }
    Ok(bytes)
}

/// Decodes Base64 using either the standard or URL-safe alphabet with indifferent padding.
///
/// Embedded ASCII whitespace (such as MIME line wraps) is ignored while enforcing
/// `max_output_bytes`.
///
/// # Errors
///
/// Returns [`Base64Error::TooLarge`] when input or decoded output exceeds `max_output_bytes`, or
/// [`Base64Error::InvalidEncoding`] when the payload is malformed.
pub fn decode_bytes(input: &str, max_output_bytes: usize) -> Result<Vec<u8>, Base64Error> {
    let prepared = prepare_base64(input, max_output_bytes)?;
    let engine = if prepared.uses_url_safe {
        &URL_SAFE_INDIFFERENT
    } else {
        &STANDARD_INDIFFERENT
    };
    decode_with_engine(engine, &prepared.bytes, max_output_bytes)
}

/// Decodes standard-alphabet Base64 (padding-indifferent) while enforcing `max_output_bytes`.
///
/// # Errors
///
/// Returns [`Base64Error::TooLarge`] when input or decoded output exceeds `max_output_bytes`, or
/// [`Base64Error::InvalidEncoding`] when the payload is malformed.
pub fn decode_standard_exact(input: &str, max_output_bytes: usize) -> Result<Vec<u8>, Base64Error> {
    let prepared = prepare_base64(input, max_output_bytes)?;
    decode_with_engine(&STANDARD_INDIFFERENT, &prepared.bytes, max_output_bytes)
}

/// Decodes Base64 (standard or URL-safe, padding-indifferent) into a UTF-8 string.
///
/// # Errors
///
/// Returns [`Base64Error`] on size limit violations, invalid Base64 syntax, or non-UTF-8 bytes.
pub fn decode_utf8(input: &str, max_output_bytes: usize) -> Result<String, Base64Error> {
    let bytes = decode_bytes(input, max_output_bytes)?;
    String::from_utf8(bytes).map_err(|_err| Base64Error::InvalidUtf8)
}

/// Encodes `bytes` using standard Base64 with `=` padding.
#[must_use]
pub fn encode_standard(bytes: &[u8]) -> String {
    STANDARD_PADDED.encode(bytes)
}

/// Encodes `bytes` using URL-safe Base64 without `=` padding.
#[must_use]
pub fn encode_url_safe_no_pad(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_standard_and_url_safe_with_or_without_padding() {
        let sample = b"\xfb\xff\xfehello world";
        let std_padded = encode_standard(sample);
        let std_unpadded = std_padded.trim_end_matches('=');
        let url_unpadded = encode_url_safe_no_pad(sample);
        let wrapped = format!("{}\r\n{}", &std_padded[..8], &std_padded[8..]);

        assert_eq!(decode_bytes(&std_padded, 64).unwrap(), sample);
        assert_eq!(decode_bytes(std_unpadded, 64).unwrap(), sample);
        assert_eq!(decode_bytes(&url_unpadded, 64).unwrap(), sample);
        assert_eq!(decode_bytes(&wrapped, 64).unwrap(), sample);
        assert_eq!(decode_standard_exact(&std_padded, 64).unwrap(), sample);
        decode_standard_exact(&url_unpadded, 64).unwrap_err();
    }

    #[test]
    fn enforces_max_output_bytes_and_utf8() {
        let encoded = encode_standard(b"0123456789");
        assert_eq!(
            decode_bytes(&encoded, 9),
            Err(Base64Error::TooLarge { max_bytes: 9 })
        );
        assert_eq!(decode_utf8(&encoded, 10).unwrap(), "0123456789");
        assert_eq!(
            decode_utf8(&encode_standard(&[0xff, 0xfe]), 10),
            Err(Base64Error::InvalidUtf8)
        );
        assert!(matches!(
            decode_bytes("!!!not-base64!!!", 32),
            Err(Base64Error::InvalidEncoding(_))
        ));
        assert!(matches!(
            decode_bytes("proxies:\n  - name: a\n", 1024),
            Err(Base64Error::InvalidEncoding(_))
        ));
        assert!(matches!(
            decode_bytes("éééé", 64),
            Err(Base64Error::InvalidEncoding(_))
        ));
    }

    #[test]
    fn rejects_excessive_encoded_length_before_decoding() {
        let huge = "A".repeat(40);
        assert_eq!(
            decode_bytes(&huge, 4),
            Err(Base64Error::TooLarge { max_bytes: 4 })
        );
    }
}
