//! V2Fly v5 (`JSONv5`) outbound codec.

mod common;
mod protocols;
mod stream;

use std::cell::RefCell;

use serde::ser::{Serialize, SerializeMap as _, SerializeSeq as _, Serializer};
use serde_json::{Map, Value};

use crate::formats::{EmitOptions, EmitOutput, ParseOutput, TranspileError};
use crate::ir::{DialOptions, IrDocument, IrNode};
use crate::wire::{helpers, json};

/// Parses a V2Fly v5 (`JSONv5`) outbound configuration into canonical IR.
///
/// Accepts either `{ "outbounds": [...] }` or a bare JSON array `[...]`. Uses `tag` or falls back
/// to `metadata.TagName`. Skips `loopback` and `dns` outbounds silently, and skips malformed or
/// unsupported entries with warnings.
///
/// # Errors
///
/// Returns [`TranspileError`] when JSON parsing fails or the top-level document shape is invalid.
pub(crate) fn parse(content: &str, source: &str) -> Result<ParseOutput, TranspileError> {
    let root = json::parse_json(content)?;
    parse_value(&root, source)
}

/// Parses an already-decoded V2Fly v5 outbound JSON/YAML value into canonical IR.
pub(crate) fn parse_value(root: &Value, source: &str) -> Result<ParseOutput, TranspileError> {
    let outbounds = extract_outbounds(root)?;
    let mut nodes = Vec::with_capacity(outbounds.len());
    let mut warnings = Vec::new();

    for (idx, item) in outbounds.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            warnings.push(format!(
                "skipping v2fly outbound #{idx}: expected JSON object"
            ));
            continue;
        };
        let protocol_name = match common::optional_non_empty_str(obj, "protocol", "protocol") {
            Ok(Some(name)) => name,
            Ok(None) => {
                warnings.push(format!(
                    "skipping v2fly outbound #{idx}: missing protocol field"
                ));
                continue;
            }
            Err(err) => {
                warnings.push(format!("skipping v2fly outbound #{idx}: {err}"));
                continue;
            }
        };

        if matches!(protocol_name, "loopback" | "dns") {
            continue;
        }

        let tag = match resolve_tag(obj, protocol_name, source, idx) {
            Ok(tag) => tag,
            Err(err) => {
                warnings.push(format!("skipping v2fly outbound #{idx}: {err}"));
                continue;
            }
        };

        match parse_outbound(obj, protocol_name, &tag, &mut warnings) {
            Ok(Some(node)) => nodes.push(node),
            Ok(None) => {}
            Err(err) => warnings.push(format!("skipping v2fly outbound \"{tag}\": {err}")),
        }
    }

    Ok(ParseOutput {
        document: IrDocument { nodes },
        warnings,
    })
}

fn extract_outbounds(root: &Value) -> Result<&[Value], TranspileError> {
    match root {
        Value::Array(items) => Ok(items),
        Value::Object(map) => map
            .get("outbounds")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .ok_or_else(|| {
                TranspileError::invalid("V2Fly document is missing \"outbounds\" array")
            }),
        _ => Err(TranspileError::invalid(
            "V2Fly document must be a JSON object or array",
        )),
    }
}

fn resolve_tag(
    obj: &Map<String, Value>,
    protocol_name: &str,
    source: &str,
    idx: usize,
) -> Result<String, crate::wire::FieldError> {
    if let Some(tag) = common::optional_non_empty_str(obj, "tag", "tag")? {
        return Ok(tag.to_owned());
    }
    if let Some(metadata) = helpers::optional_object(obj, "metadata", "metadata")?
        && let Some(tag_name) =
            common::optional_non_empty_str(metadata, "TagName", "metadata.TagName")?
    {
        return Ok(tag_name.to_owned());
    }
    if source.is_empty() {
        Ok(format!("{protocol_name}-{idx}"))
    } else {
        Ok(format!("{source}-{idx}"))
    }
}

fn parse_outbound(
    obj: &Map<String, Value>,
    protocol_name: &str,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<IrNode>, crate::wire::FieldError> {
    let mut dial = DialOptions {
        send_through: common::optional_non_empty_str(obj, "sendThrough", "sendThrough")?
            .map(str::to_owned),
        ..DialOptions::default()
    };

    if let Some(strategy) = common::optional_non_empty_str(obj, "domainStrategy", "domainStrategy")?
    {
        dial.ip_version = common::parse_ip_strategy(strategy)?;
    }

    if let Some(proxy_settings) = helpers::optional_object(obj, "proxySettings", "proxySettings")?
        && let Some(detour) =
            common::optional_non_empty_str(proxy_settings, "tag", "proxySettings.tag")?
    {
        dial.detour = Some(detour.to_owned());
    }

    let parsed_stream = match helpers::optional_object(obj, "streamSettings", "streamSettings")? {
        Some(stream_obj) => stream::parse_stream_settings(stream_obj, tag, &mut dial, warnings)?,
        None => stream::ParsedStream::default(),
    };

    let mux = match helpers::optional_object(obj, "mux", "mux")? {
        Some(mux_obj) => stream::parse_mux(mux_obj)?,
        None => None,
    };

    let settings = helpers::optional_object(obj, "settings", "settings")?;
    let Some(protocol) = protocols::parse_protocol(
        protocol_name,
        settings,
        parsed_stream,
        mux,
        &mut dial,
        tag,
        warnings,
    )?
    else {
        return Ok(None);
    };

    Ok(Some(IrNode {
        tag: tag.to_owned(),
        protocol,
        dial,
        auxiliary: false,
    }))
}

struct OutboundStream<'a> {
    nodes: &'a [IrNode],
    warnings: &'a RefCell<Vec<String>>,
}

impl Serialize for OutboundStream<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(None)?;
        let mut warnings = self.warnings.borrow_mut();
        for node in self.nodes {
            let Some(emitted) =
                protocols::emit_protocol(&node.protocol, &node.dial, &node.tag, &mut warnings)
            else {
                continue;
            };

            let mut obj = Map::new();
            obj.insert("tag".to_owned(), Value::String(node.tag.clone()));
            obj.insert(
                "protocol".to_owned(),
                Value::String(emitted.protocol.to_owned()),
            );
            common::insert_str(&mut obj, "sendThrough", node.dial.send_through.as_deref());
            if let Some(strategy) = node.dial.ip_version {
                if let Some(mapped) = common::emit_ip_strategy(strategy) {
                    obj.insert(
                        "domainStrategy".to_owned(),
                        Value::String(mapped.to_owned()),
                    );
                } else {
                    warnings.push(format!(
                        "v2fly outbound \"{}\": omitting unsupported ip_version preference",
                        node.tag
                    ));
                }
            }
            if let Some(detour) = node.dial.detour.as_deref() {
                let mut proxy_settings = Map::new();
                proxy_settings.insert("tag".to_owned(), Value::String(detour.to_owned()));
                obj.insert("proxySettings".to_owned(), Value::Object(proxy_settings));
            }
            if let Some(settings) = emitted.settings {
                obj.insert("settings".to_owned(), Value::Object(settings));
            }
            if let Some(stream_settings) = emitted.stream_settings {
                obj.insert("streamSettings".to_owned(), Value::Object(stream_settings));
            }
            if let Some(mux) = emitted.mux {
                obj.insert("mux".to_owned(), mux);
            }
            seq.serialize_element(&obj)?;
        }
        seq.end()
    }
}

/// Emits canonical IR as V2Fly v5 (`JSONv5`) `{ "outbounds": [...] }` JSON, streaming one outbound
/// at a time.
///
/// Unsupported protocols, transports, ciphers, or security layers are skipped with per-node
/// warnings so security settings are never silently downgraded.
///
/// # Errors
///
/// Returns [`TranspileError`] when JSON serialization fails.
pub(crate) fn emit(doc: &IrDocument, _options: &EmitOptions) -> Result<EmitOutput, TranspileError> {
    let warnings = RefCell::new(Vec::new());
    let mut buf = Vec::new();
    let mut ser = serde_json::Serializer::pretty(&mut buf);
    let ser_err = |err: serde_json::Error| {
        TranspileError::invalid(format!("failed to serialize V2Fly JSON: {err}"))
    };

    let mut root = ser.serialize_map(None).map_err(ser_err)?;
    root.serialize_entry(
        "outbounds",
        &OutboundStream {
            nodes: &doc.nodes,
            warnings: &warnings,
        },
    )
    .map_err(ser_err)?;
    serde::ser::SerializeMap::end(root).map_err(ser_err)?;

    let content = String::from_utf8(buf)
        .map_err(|err| TranspileError::invalid(format!("invalid UTF-8 output: {err}")))?;
    Ok(EmitOutput {
        content,
        warnings: warnings.into_inner(),
    })
}
