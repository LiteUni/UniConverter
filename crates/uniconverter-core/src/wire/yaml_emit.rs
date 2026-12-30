//! Deterministic 2-space block YAML 1.2 serializer over `serde_json::Value`.

use std::fmt::Write as _;

use serde_json::{Map, Value};

/// Serializes a JSON value as deterministic 2-space indented block YAML ending with a newline.
#[must_use]
pub fn emit_yaml(value: &Value) -> String {
    let mut out = String::new();
    match value {
        Value::Object(map) if !map.is_empty() => write_mapping(map, 0, &mut out),
        Value::Array(items) if !items.is_empty() => write_sequence(items, 0, &mut out),
        other => {
            write_scalar_or_empty(other, &mut out);
            out.push('\n');
        }
    }
    out
}

fn write_indent(depth: usize, out: &mut String) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn write_scalar_or_empty(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(num) => out.push_str(&num.to_string()),
        Value::String(text) => write_string(text, out),
        Value::Array(_) => out.push_str("[]"),
        Value::Object(_) => out.push_str("{}"),
    }
}

fn is_inline(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => true,
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
    }
}

fn write_entry(key: &str, value: &Value, block_depth: usize, out: &mut String) {
    write_key(key, out);
    out.push(':');
    if is_inline(value) {
        out.push(' ');
        write_scalar_or_empty(value, out);
        out.push('\n');
    } else {
        out.push('\n');
        write_block(value, block_depth, out);
    }
}

fn write_mapping(map: &Map<String, Value>, depth: usize, out: &mut String) {
    for (key, value) in map {
        write_indent(depth, out);
        write_entry(key, value, depth + 1, out);
    }
}

fn write_sequence(items: &[Value], depth: usize, out: &mut String) {
    for item in items {
        write_indent(depth, out);
        if is_inline(item) {
            out.push_str("- ");
            write_scalar_or_empty(item, out);
            out.push('\n');
            continue;
        }
        match item {
            Value::Object(map) => {
                out.push_str("- ");
                let mut entries = map.iter();
                if let Some((first_key, first_val)) = entries.next() {
                    write_entry(first_key, first_val, depth + 2, out);
                    for (key, val) in entries {
                        write_indent(depth + 1, out);
                        write_entry(key, val, depth + 2, out);
                    }
                }
            }
            Value::Array(nested) => {
                out.push_str("-\n");
                write_sequence(nested, depth + 1, out);
            }
            _ => unreachable!("inline variants already handled"),
        }
    }
}

fn write_block(value: &Value, depth: usize, out: &mut String) {
    match value {
        Value::Object(map) => write_mapping(map, depth, out),
        Value::Array(items) => write_sequence(items, depth, out),
        other => {
            write_indent(depth, out);
            write_scalar_or_empty(other, out);
            out.push('\n');
        }
    }
}

fn write_key(key: &str, out: &mut String) {
    if key == "<<" || needs_quotes(key) {
        write_double_quoted(key, out);
    } else {
        out.push_str(key);
    }
}

fn write_string(text: &str, out: &mut String) {
    if needs_quotes(text) {
        write_double_quoted(text, out);
    } else {
        out.push_str(text);
    }
}

fn needs_quotes(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    if text.starts_with(char::is_whitespace) || text.ends_with(char::is_whitespace) {
        return true;
    }
    if text.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                '\u{0085}' | '\u{2028}' | '\u{2029}' | '[' | ']' | '{' | '}' | ','
            )
    }) {
        return true;
    }
    if is_yaml_keyword(text) || is_numeric_like(text) || text == "<<" {
        return true;
    }
    if let Some(first) = text.as_bytes().first()
        && matches!(
            first,
            b'-' | b'?'
                | b':'
                | b','
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'#'
                | b'&'
                | b'*'
                | b'!'
                | b'|'
                | b'>'
                | b'\''
                | b'"'
                | b'%'
                | b'@'
                | b'`'
        )
    {
        return true;
    }
    text.ends_with(':') || text.contains(": ") || text.contains(" #") || text.contains(":\t")
}

fn is_yaml_keyword(text: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "true", "false", "yes", "no", "on", "off", "y", "n", "null", "~",
    ];
    KEYWORDS
        .iter()
        .any(|keyword| text.eq_ignore_ascii_case(keyword))
}

fn is_numeric_like(text: &str) -> bool {
    let body = text.strip_prefix(['+', '-']).unwrap_or(text);
    if body.is_empty() {
        return false;
    }
    if body.eq_ignore_ascii_case(".inf") || body.eq_ignore_ascii_case(".nan") {
        return true;
    }
    let bytes = body.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'0' {
        let rest = &bytes[2..];
        match bytes[1] {
            b'x' | b'X' => {
                return !rest.is_empty()
                    && rest.iter().all(|b| b.is_ascii_hexdigit() || *b == b'_');
            }
            b'o' | b'O' => {
                return !rest.is_empty() && rest.iter().all(|b| matches!(b, b'0'..=b'7' | b'_'));
            }
            b'b' | b'B' => {
                return !rest.is_empty() && rest.iter().all(|b| matches!(b, b'0' | b'1' | b'_'));
            }
            _ => {}
        }
    }
    // Quote any digit/underscore/dot/exponent/colon number form (including "0123", "123456", and
    // YAML 1.1 sexagesimals like "1:30").
    if bytes
        .iter()
        .all(|b| b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'e' | b'E' | b'+' | b'-'))
    {
        return bytes[0].is_ascii_digit()
            || (bytes[0] == b'.' && bytes.get(1).is_some_and(u8::is_ascii_digit));
    }
    false
}

fn write_double_quoted(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            c if c.is_control() || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}') => {
                let code = u32::from(c);
                if code <= 0xffff {
                    let _ = write!(out, "\\u{code:04x}");
                } else {
                    let _ = write!(out, "\\U{code:08x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::wire::yaml;

    #[test]
    fn round_trips_special_scalars_and_nested_structures() {
        let input = json!({
            "proxies": [
                {
                    "name": "0123",
                    "type": "ss",
                    "server": "example.com",
                    "port": 443,
                    "password": "123456",
                    "udp": true,
                    "empty": "",
                    "keywords": ["yes", "no", "on", "off", "true", "false", "null", "~", "Y", "N"],
                    "nums": ["0x1a", "0o77", "0b101", "1.5", ".inf", "-.inf", ".nan", "1:30"],
                    "ws": " leading",
                    "ws_end": "trailing ",
                    "multiline": "line1\nline2\t\"quoted\"\\slash",
                    "ctrl": "a\x07b\0c\u{2028}d",
                    "indicators": ["-dash", "#hash", "a: b", "a #c", "trail:", "[flow]", "{map}", "a,b"],
                    "merge_key_map": { "<<": "literal" },
                    "empty_map": {},
                    "empty_arr": [],
                }
            ],
            "nested": [[1, 2], {}],
        });

        let emitted = emit_yaml(&input);
        let reparsed = yaml::parse_yaml(&emitted).unwrap();
        assert_eq!(reparsed, input, "emitted YAML:\n{emitted}");
    }

    #[test]
    fn quotes_ambiguous_scalars_and_emits_two_space_block_indent() {
        let input = json!({
            "proxies": [
                {
                    "name": "0123",
                    "type": "vless",
                    "flag": "yes",
                    "code": "123456",
                }
            ]
        });
        let emitted = emit_yaml(&input);
        assert_eq!(
            emitted,
            "proxies:\n  - name: \"0123\"\n    type: vless\n    flag: \"yes\"\n    code: \"123456\"\n"
        );
    }

    #[test]
    fn round_trips_root_scalars_and_empty_containers() {
        for val in [
            json!(null),
            json!(true),
            json!(42),
            json!("hello"),
            json!("yes"),
            json!([]),
            json!({}),
        ] {
            let emitted = emit_yaml(&val);
            assert!(emitted.ends_with('\n'));
            assert_eq!(yaml::parse_yaml(&emitted).unwrap(), val);
        }
    }
}
