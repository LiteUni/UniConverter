//! Strict upstream sing-box JSON codec.
//!
//! Reuses shared serialization helpers from [`crate::formats::singbox_common`] and rejects every
//! Hiddify-only protocol or extension with an explicit per-node warning instead of silently
//! downgrading fields.

use serde_json::Value;

use crate::formats::singbox_common::{self, DialectHooks};
use crate::formats::{EmitOptions, EmitOutput, ParseOutput, TranspileError};
use crate::ir::IrDocument;

struct UpstreamHooks;

impl DialectHooks for UpstreamHooks {
    fn dialect_name(&self) -> &'static str {
        "sing-box"
    }
}

/// Parses an upstream sing-box configuration into canonical IR.
///
/// # Errors
///
/// Returns [`TranspileError`] when document parsing fails or the root lacks `outbounds` and
/// `endpoints`.
pub(crate) fn parse(content: &str, source: &str) -> Result<ParseOutput, TranspileError> {
    singbox_common::parse_config(content, source, &UpstreamHooks)
}

/// Parses an already-decoded upstream sing-box configuration value into canonical IR.
pub(crate) fn parse_value(value: &Value) -> Result<ParseOutput, TranspileError> {
    singbox_common::parse_value(value, &UpstreamHooks)
}

/// Emits canonical IR as upstream sing-box JSON (`outbounds`, plus `endpoints` when non-empty).
///
/// # Errors
///
/// Returns [`TranspileError`] when JSON serialization fails.
pub(crate) fn emit(doc: &IrDocument, options: &EmitOptions) -> Result<EmitOutput, TranspileError> {
    singbox_common::emit_config(doc, options, &UpstreamHooks)
}
