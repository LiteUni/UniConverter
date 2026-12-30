//! Clash / mihomo YAML and JSON codec.

mod common;
mod emit;
mod parse;

use serde_json::Value;

use crate::formats::{EmitOptions, EmitOutput, ParseOutput, TranspileError};
use crate::ir::IrDocument;

/// Parses a Clash YAML or JSON configuration document into canonical IR.
///
/// Non-`proxies` top-level keys (such as `proxy-groups`, `rules`, and `dns`) are ignored
/// silently. Malformed or unsupported individual proxy entries are skipped with warnings.
///
/// # Errors
///
/// Returns [`TranspileError`] when the input cannot be parsed as a bounded JSON/YAML object or
/// when `proxies` is present and not an array.
pub(crate) fn parse(content: &str, source: &str) -> Result<ParseOutput, TranspileError> {
    parse::parse_document(content, source)
}

/// Parses an already-decoded Clash JSON/YAML object value into canonical IR.
pub(crate) fn parse_value(value: Value, source: &str) -> Result<ParseOutput, TranspileError> {
    parse::parse_value(value, source)
}

/// Emits canonical IR as Clash YAML (or pretty JSON when `options.clash_json` is set).
///
/// Uniquely chained Shadowsocks + ShadowTLS pairs are folded back into inline `plugin: shadow-tls`
/// entries. Unfolded ShadowTLS nodes and nodes detouring through them are skipped with warnings.
///
/// # Errors
///
/// Returns [`TranspileError`] when JSON serialization fails.
pub(crate) fn emit(doc: &IrDocument, options: &EmitOptions) -> Result<EmitOutput, TranspileError> {
    emit::emit_document(doc, options)
}
