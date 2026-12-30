//! Core IR, wire-format utilities, format detection, and dialect codecs for UniConverter.

pub mod detect;
pub mod formats;
pub mod ir;
pub mod passes;
pub mod wire;

pub use self::detect::{DetectError, Format, detect_format};
pub use self::formats::{EmitOptions, EmitOutput, ParseOutput, TranspileError};
pub use self::ir::{
    DialOptions, IpStrategy, IrDocument, IrNode, IrProtocol, MultiplexOptions, TlsOptions,
    Transport,
};
pub use self::wire::{Base64Error, FieldError, FieldShape, YamlError};

/// Parses proxy outbound configuration text into canonical IR.
///
/// Automatically detects the dialect when `format` is `None`.
///
/// # Errors
///
/// Returns [`TranspileError`] when format detection or dialect parsing fails.
pub fn parse_input(
    content: &str,
    source: &str,
    format: Option<Format>,
) -> Result<ParseOutput, TranspileError> {
    match format {
        Some(Format::Clash) => formats::clash::parse(content, source),
        Some(Format::SingBox) => formats::singbox::parse(content, source),
        Some(Format::Hiddify) => formats::hiddify::parse(content, source),
        Some(Format::Xray) => formats::xray::parse(content, source),
        Some(Format::V2Fly) => formats::v2fly::parse(content, source),
        Some(Format::Uri) => formats::uri::parse(content, source),
        None => match detect::detect_and_parse(content)? {
            detect::DetectedInput::PlainUri => {
                Ok(formats::uri::parse_lines(content.trim(), source))
            }
            detect::DetectedInput::DecodedUri(decoded) => {
                Ok(formats::uri::parse_lines(&decoded, source))
            }
            detect::DetectedInput::Object {
                format: detected,
                value,
            } => match detected {
                Format::Clash => formats::clash::parse_value(value, source),
                Format::SingBox => formats::singbox::parse_value(&value),
                Format::Hiddify => formats::hiddify::parse_value(&value),
                Format::Xray => formats::xray::parse_value(&value, source),
                Format::V2Fly => formats::v2fly::parse_value(&value, source),
                Format::Uri => unreachable!("classify_object never returns Format::Uri"),
            },
        },
    }
}

/// Emits a canonical IR document in the requested target dialect.
///
/// # Errors
///
/// Returns [`TranspileError`] when the target dialect cannot represent required node settings.
pub fn emit_document(
    doc: &IrDocument,
    target: Format,
    options: &EmitOptions,
) -> Result<EmitOutput, TranspileError> {
    match target {
        Format::Clash => formats::clash::emit(doc, options),
        Format::SingBox => formats::singbox::emit(doc, options),
        Format::Hiddify => formats::hiddify::emit(doc, options),
        Format::Xray => formats::xray::emit(doc, options),
        Format::V2Fly => formats::v2fly::emit(doc, options),
        Format::Uri => formats::uri::emit(doc, options),
    }
}

/// Parses `content` (auto-detecting the source dialect when `input_format` is `None`) and emits
/// it in `target`, concatenating parse and emit warnings in order.
///
/// # Errors
///
/// Returns [`TranspileError`] when detection, parsing, or emission fails.
pub fn transpile(
    content: &str,
    source: &str,
    input_format: Option<Format>,
    target: Format,
    options: &EmitOptions,
) -> Result<EmitOutput, TranspileError> {
    let parsed = parse_input(content, source, input_format)?;
    let mut emitted = emit_document(&parsed.document, target, options)?;
    if !parsed.warnings.is_empty() {
        let mut warnings = parsed.warnings;
        warnings.append(&mut emitted.warnings);
        emitted.warnings = warnings;
    }
    Ok(emitted)
}
