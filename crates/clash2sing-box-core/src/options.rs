//! Conversion options and `--outbound-group` parsing.

use std::str::FromStr;

use fancy_regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Target sing-box build variant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SingboxVariant {
    /// Official upstream sing-box.
    #[default]
    Upstream,
    /// Hiddify sing-box fork supporting extra protocols and transports.
    Hiddify,
}

/// Top-level options controlling Clash to sing-box conversion.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Target sing-box build variant.
    pub variant: SingboxVariant,
    /// Outbound and proxy group options.
    pub outbound: Option<OutboundOptions>,
}

/// Outbound-level conversion and group generation options.
#[derive(Debug, Clone, Default)]
pub struct OutboundOptions {
    /// Optional domain resolver settings applied when proxies declare `ip-version`.
    pub domainresolver: Option<DomainResolverOptions>,
    /// Extra proxy groups, each collecting outbounds whose tag matches the regex.
    pub group: Vec<GroupSpec>,
    /// Tags to keep out of every URLTest group so they remain manually selectable only.
    pub no_urltest: Vec<String>,
    /// Selector outbound settings.
    pub selector: Option<SelectorOptions>,
}

/// Domain resolver reference attached to outbounds and endpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainResolverOptions {
    /// Tag of the DNS server used for `domain_resolver`.
    pub tag: Option<String>,
}

/// Selector outbound configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectorOptions {
    /// Zero-based (or negative) ordinal selecting the default outbound in the selector.
    pub default: Option<isize>,
    /// Custom selector outbound tags.
    pub tag: Option<Vec<String>>,
}

/// A parsed `--outbound-group` specification in `tag=regex` form.
#[derive(Debug, Clone)]
pub struct GroupSpec {
    /// Tag of the generated selector group.
    pub tag: String,
    /// Flagless regex matched against outbound tags.
    pub matcher: Regex,
}

/// Error returned when parsing a [`GroupSpec`] fails.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GroupSpecParseError {
    /// The input lacks `=`, has an empty tag, or has an empty pattern.
    #[error("must look like \"tag=regex\"")]
    InvalidFormat,
    /// The regular expression pattern failed to compile.
    #[error("invalid regex: {0}")]
    InvalidRegex(String),
}

impl GroupSpec {
    /// Parses a `tag=regex` specification, splitting on the first `=`.
    ///
    /// Splitting on the first `=` leaves the pattern free to contain `=`, such as in lookaheads.
    ///
    /// # Errors
    ///
    /// Returns [`GroupSpecParseError::InvalidFormat`] when `=` is missing or either side is
    /// empty, or [`GroupSpecParseError::InvalidRegex`] when the pattern does not compile.
    pub fn parse(entry: &str) -> Result<Self, GroupSpecParseError> {
        let Some((tag, pattern)) = entry.split_once('=') else {
            return Err(GroupSpecParseError::InvalidFormat);
        };
        if tag.is_empty() || pattern.is_empty() {
            return Err(GroupSpecParseError::InvalidFormat);
        }
        let compiled_pattern = rewrite_js_word_boundaries(pattern);
        let matcher = Regex::new(&compiled_pattern)
            .map_err(|err| GroupSpecParseError::InvalidRegex(err.to_string()))?;
        Ok(Self {
            tag: tag.to_owned(),
            matcher,
        })
    }
}

/// Rewrites `\b`/`\B` outside character classes to ASCII word boundaries matching JS regexes.
///
/// In JavaScript, flagless `\b` uses ASCII `[0-9A-Za-z_]`, so CJK characters adjacent to ASCII
/// region codes (such as `香港HK节点`) act as boundaries; Rust's Unicode `\b` treats them as
/// word characters.
fn rewrite_js_word_boundaries(pattern: &str) -> String {
    const ASCII_BOUNDARY: &str =
        "(?:(?<=[0-9A-Za-z_])(?![0-9A-Za-z_])|(?<![0-9A-Za-z_])(?=[0-9A-Za-z_]))";
    const ASCII_NON_BOUNDARY: &str =
        "(?:(?<=[0-9A-Za-z_])(?=[0-9A-Za-z_])|(?<![0-9A-Za-z_])(?![0-9A-Za-z_]))";

    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    let mut in_char_class = false;
    let mut class_start = false;
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let Some(next) = chars.next() else {
                out.push('\\');
                break;
            };
            if !in_char_class && next == 'b' {
                out.push_str(ASCII_BOUNDARY);
            } else if !in_char_class && next == 'B' {
                out.push_str(ASCII_NON_BOUNDARY);
            } else {
                out.push('\\');
                out.push(next);
            }
            class_start = false;
            continue;
        }
        if !in_char_class && ch == '[' {
            in_char_class = true;
            class_start = true;
            out.push(ch);
            continue;
        }
        if in_char_class {
            if class_start && ch == '^' {
                out.push(ch);
                continue;
            }
            if !class_start && ch == ']' {
                in_char_class = false;
            }
            class_start = false;
        }
        out.push(ch);
    }
    out
}

impl FromStr for GroupSpec {
    type Err = GroupSpecParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_on_first_equals_and_keeps_lookahead() {
        let spec = GroupSpec::parse("ai=GPT(?=⁺)").unwrap();
        assert_eq!(spec.tag, "ai");
        assert_eq!(spec.matcher.as_str(), "GPT(?=⁺)");
        assert!(spec.matcher.is_match("GPT⁺").unwrap());
        assert!(!spec.matcher.is_match("GPT").unwrap());
    }

    #[test]
    fn rejects_invalid_formats() {
        for entry in ["hk", "=HK", "hk="] {
            let err = GroupSpec::parse(entry).unwrap_err();
            assert_eq!(err.to_string(), "must look like \"tag=regex\"");
        }
    }

    #[test]
    fn rejects_invalid_regex() {
        let err = GroupSpec::parse("hk=[unterminated").unwrap_err();
        assert!(
            err.to_string().starts_with("invalid regex: "),
            "unexpected error: {err}"
        );
    }
}
