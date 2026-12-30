//! Format enumeration and automatic input dialect detection.

use std::fmt;
use std::str::FromStr;

use serde_json::{Map, Value};
use thiserror::Error;

use crate::wire::base64_text::{self, MAX_BASE64_OUTPUT_BYTES};
use crate::wire::json::{self, JsonParseError};
use crate::wire::yaml::{self, MAX_NESTING_DEPTH, MAX_NODES};

/// Supported proxy configuration dialects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// Clash / mihomo YAML or JSON proxy list.
    Clash,
    /// Upstream sing-box JSON configuration.
    SingBox,
    /// Hiddify sing-box fork JSON configuration.
    Hiddify,
    /// Xray-core JSON outbound configuration.
    Xray,
    /// V2Fly / V2Ray JSON outbound configuration.
    V2Fly,
    /// Line-delimited proxy share URIs (plain or Base64 subscription).
    Uri,
}

impl Format {
    /// Returns the canonical lowercase CLI/API identifier for this format.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clash => "clash",
            Self::SingBox => "sing-box",
            Self::Hiddify => "hiddify",
            Self::Xray => "xray",
            Self::V2Fly => "v2fly",
            Self::Uri => "uri",
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Format {
    type Err = DetectError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "clash" => Ok(Self::Clash),
            "sing-box" => Ok(Self::SingBox),
            "hiddify" => Ok(Self::Hiddify),
            "xray" => Ok(Self::Xray),
            "v2fly" => Ok(Self::V2Fly),
            "uri" => Ok(Self::Uri),
            other => Err(DetectError::UnknownFormat(other.to_owned())),
        }
    }
}

/// Error returned when format parsing or automatic input detection fails.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DetectError {
    /// An explicit format string did not match any known dialect.
    #[error("unknown format \"{0}\" (expected clash, sing-box, hiddify, xray, v2fly, or uri)")]
    UnknownFormat(String),
    /// The input contains only whitespace or comments.
    #[error("input is empty")]
    EmptyInput,
    /// The document structure is ambiguous between multiple dialects.
    #[error("input format is ambiguous: {0}")]
    AmbiguousFormat(String),
    /// No known dialect matched the input.
    #[error("could not detect input format")]
    UnrecognizedFormat,
}

const URI_SCHEMES: &[&str] = &[
    "ss://",
    "vmess://",
    "vless://",
    "trojan://",
    "hysteria://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "anytls://",
    "snell://",
    "socks://",
    "socks5://",
    "wireguard://",
    "wg://",
    "ssh://",
    "shadowtls://",
    "http://",
    "https://",
    "naive+https://",
    "naive+quic://",
    "naive://",
];

const HIDDIFY_TYPES: &[&str] = &[
    "mieru",
    "sudoku",
    "shadowquic",
    "trusttunnel",
    "masque",
    "awg",
];

fn starts_with_proxy_uri(text: &str) -> bool {
    let Some(first_line) = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
    else {
        return false;
    };
    let Some((scheme, _)) = first_line.split_once("://") else {
        return false;
    };
    if scheme.contains(char::is_whitespace) {
        return false;
    }
    let lower = first_line.to_ascii_lowercase();
    URI_SCHEMES.iter().any(|scheme| lower.starts_with(scheme))
}

const V2FLY_SS_METHODS: &[&str] = &["AES_128_GCM", "AES_256_GCM", "CHACHA20_POLY1305", "NONE"];

fn is_v2fly_outbound(outbound: &Map<String, Value>) -> bool {
    if outbound.get("metadata").is_some_and(Value::is_object) {
        return true;
    }

    if let Some(stream) = outbound.get("streamSettings").and_then(Value::as_object)
        && (stream.contains_key("transport")
            || stream.contains_key("transportSettings")
            || stream.contains_key("securitySettings")
            || stream.contains_key("socketSettings")
            || stream.get("security").and_then(Value::as_str) == Some("utls"))
    {
        return true;
    }

    let protocol = outbound.get("protocol").and_then(Value::as_str);
    if let Some(settings) = outbound.get("settings").and_then(Value::as_object) {
        if matches!(protocol, Some("vmess" | "vless")) && settings.contains_key("uuid") {
            return true;
        }
        if protocol == Some("hysteria2") && settings.get("server").is_some_and(Value::is_array) {
            return true;
        }
        if protocol == Some("shadowsocks")
            && settings
                .get("method")
                .and_then(Value::as_str)
                .is_some_and(|method| V2FLY_SS_METHODS.contains(&method))
        {
            return true;
        }
    }

    false
}

fn is_hiddify_entry(entry: &Map<String, Value>) -> bool {
    if let Some(entry_type) = entry.get("type").and_then(Value::as_str) {
        if HIDDIFY_TYPES.contains(&entry_type) {
            return true;
        }
        if entry_type == "vless"
            && entry
                .get("encryption")
                .and_then(Value::as_str)
                .is_some_and(|enc| !enc.is_empty() && enc != "none")
        {
            return true;
        }
    }
    if entry.contains_key("finalmask") {
        return true;
    }
    entry
        .get("transport")
        .and_then(|t| t.get("type"))
        .and_then(Value::as_str)
        .is_some_and(|kind| matches!(kind, "xhttp" | "kcp"))
}

fn classify_object(map: &Map<String, Value>) -> Result<Format, DetectError> {
    if map.get("proxies").is_some_and(Value::is_array) {
        return Ok(Format::Clash);
    }

    let outbounds = map.get("outbounds").and_then(Value::as_array);
    let endpoints = map.get("endpoints").and_then(Value::as_array);
    if outbounds.is_none() && endpoints.is_none() {
        return Err(DetectError::UnrecognizedFormat);
    }

    let mut saw_protocol = false;
    let mut saw_type = false;
    let mut is_v2fly = map.contains_key("router") || map.contains_key("services");
    let mut is_hiddify = false;

    if let Some(items) = outbounds {
        for obj in items.iter().filter_map(Value::as_object) {
            if obj.get("protocol").is_some_and(Value::is_string) {
                saw_protocol = true;
                if is_v2fly_outbound(obj) {
                    is_v2fly = true;
                }
            }
            if obj.get("type").is_some_and(Value::is_string) {
                saw_type = true;
                if is_hiddify_entry(obj) {
                    is_hiddify = true;
                }
            }
        }
    }

    if let Some(items) = endpoints {
        saw_type = true;
        for obj in items.iter().filter_map(Value::as_object) {
            if is_hiddify_entry(obj) {
                is_hiddify = true;
            }
        }
    }

    if saw_protocol && saw_type {
        return Err(DetectError::AmbiguousFormat(
            "outbounds mix \"protocol\" (Xray/V2Fly) and \"type\" (sing-box/Hiddify)".to_owned(),
        ));
    }
    if saw_protocol {
        return Ok(if is_v2fly {
            Format::V2Fly
        } else {
            Format::Xray
        });
    }
    if saw_type {
        return Ok(if is_hiddify {
            Format::Hiddify
        } else {
            Format::SingBox
        });
    }

    Err(DetectError::AmbiguousFormat(
        "outbounds array lacks distinguishing \"type\" or \"protocol\" fields".to_owned(),
    ))
}

/// Result of automatic format detection retaining any parsed object or decoded URI payload so
/// [`crate::parse_input`] does not parse or decode the same input twice.
pub(crate) enum DetectedInput {
    PlainUri,
    DecodedUri(String),
    Object { format: Format, value: Value },
}

impl DetectedInput {
    pub(crate) const fn format(&self) -> Format {
        match self {
            Self::PlainUri | Self::DecodedUri(_) => Format::Uri,
            Self::Object { format, .. } => *format,
        }
    }
}

/// Automatically detects the dialect of `content`.
///
/// Detection order: plain URI lines -> JSON object -> Base64-encoded URI subscription -> YAML object.
/// Within structured objects: Clash -> V2Fly (v5) vs Xray (default) -> Hiddify vs sing-box.
///
/// # Errors
///
/// Returns [`DetectError`] when the input is empty, malformed, unrecognized, or ambiguous.
pub fn detect_format(content: &str) -> Result<Format, DetectError> {
    detect_and_parse(content).map(|detected| detected.format())
}

/// Detects the dialect of `content` while retaining the parsed JSON/YAML object or decoded Base64
/// URI subscription for direct consumption by the matching codec.
pub(crate) fn detect_and_parse(content: &str) -> Result<DetectedInput, DetectError> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(DetectError::EmptyInput);
    }

    if starts_with_proxy_uri(trimmed) {
        return Ok(DetectedInput::PlainUri);
    }

    match json::parse_json_bounded(trimmed, MAX_NODES, MAX_NESTING_DEPTH) {
        Ok(Value::Object(map)) => {
            let format = classify_object(&map)?;
            return Ok(DetectedInput::Object {
                format,
                value: Value::Object(map),
            });
        }
        Ok(_) | Err(JsonParseError::LimitExceeded(_)) => {
            return Err(DetectError::UnrecognizedFormat);
        }
        Err(JsonParseError::Syntax) => {}
    }

    if let Ok(decoded) = base64_text::decode_utf8(trimmed, MAX_BASE64_OUTPUT_BYTES)
        && starts_with_proxy_uri(&decoded)
    {
        return Ok(DetectedInput::DecodedUri(decoded));
    }

    if let Ok(Value::Object(map)) = yaml::parse_yaml(trimmed) {
        let format = classify_object(&map)?;
        return Ok(DetectedInput::Object {
            format,
            value: Value::Object(map),
        });
    }

    Err(DetectError::UnrecognizedFormat)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_displays_all_format_names() {
        for (text, expected) in [
            ("clash", Format::Clash),
            ("sing-box", Format::SingBox),
            ("hiddify", Format::Hiddify),
            ("xray", Format::Xray),
            ("v2fly", Format::V2Fly),
            ("uri", Format::Uri),
        ] {
            assert_eq!(Format::from_str(text).unwrap(), expected);
            assert_eq!(expected.as_str(), text);
            assert_eq!(expected.to_string(), text);
        }
        assert!(matches!(
            Format::from_str("unknown"),
            Err(DetectError::UnknownFormat(_))
        ));
    }

    #[test]
    fn detects_all_six_formats() {
        assert_eq!(
            detect_format("# comment\nvless://uuid@example.com:443#node").unwrap(),
            Format::Uri
        );
        let b64_sub = base64_text::encode_standard(b"ss://YWVz@example.com:443#s1\n");
        assert_eq!(detect_format(&b64_sub).unwrap(), Format::Uri);

        assert_eq!(
            detect_format("proxies:\n  - name: a\n    type: ss\n").unwrap(),
            Format::Clash
        );
        assert_eq!(
            detect_format(r#"{"outbounds":[{"type":"trojan","tag":"t"}]}"#).unwrap(),
            Format::SingBox
        );
        assert_eq!(
            detect_format(r#"{"outbounds":[{"type":"mieru","tag":"m"}]}"#).unwrap(),
            Format::Hiddify
        );
        assert_eq!(
            detect_format(
                r#"{"outbounds":[{"type":"vless","tag":"v","transport":{"type":"xhttp"}}]}"#
            )
            .unwrap(),
            Format::Hiddify
        );
        assert_eq!(
            detect_format(
                r#"{"outbounds":[{"protocol":"vless","streamSettings":{"security":"reality"}}]}"#
            )
            .unwrap(),
            Format::Xray
        );
        assert_eq!(
            detect_format(
                r#"{"outbounds":[{"protocol":"vmess","streamSettings":{"network":"ws"}}]}"#
            )
            .unwrap(),
            Format::Xray
        );
        for v2fly_doc in [
            r#"{"router":{},"outbounds":[{"protocol":"vmess"}]}"#,
            r#"{"services":{},"outbounds":[{"protocol":"vmess"}]}"#,
            r#"{"outbounds":[{"protocol":"vmess","metadata":{"name":"n"}}]}"#,
            r#"{"outbounds":[{"protocol":"vmess","streamSettings":{"transportSettings":{}}}]}"#,
            r#"{"outbounds":[{"protocol":"vmess","streamSettings":{"security":"utls"}}]}"#,
            r#"{"outbounds":[{"protocol":"vless","settings":{"uuid":"u"}}]}"#,
            r#"{"outbounds":[{"protocol":"hysteria2","settings":{"server":[]}}]}"#,
            r#"{"outbounds":[{"protocol":"shadowsocks","settings":{"method":"AES_256_GCM"}}]}"#,
        ] {
            assert_eq!(
                detect_format(v2fly_doc).unwrap(),
                Format::V2Fly,
                "doc={v2fly_doc}"
            );
        }
    }

    #[test]
    fn rejects_empty_ambiguous_and_malformed_inputs() {
        assert_eq!(detect_format("   \n\t "), Err(DetectError::EmptyInput));
        assert_eq!(
            detect_format("{not valid"),
            Err(DetectError::UnrecognizedFormat)
        );
        assert_eq!(
            detect_format(r#"{"foo":"bar"}"#),
            Err(DetectError::UnrecognizedFormat)
        );
        assert!(matches!(
            detect_format(r#"{"outbounds":[]}"#),
            Err(DetectError::AmbiguousFormat(_))
        ));
        assert!(matches!(
            detect_format(r#"{"outbounds":[{"protocol":"vmess"},{"type":"trojan"}]}"#),
            Err(DetectError::AmbiguousFormat(_))
        ));
    }
}
