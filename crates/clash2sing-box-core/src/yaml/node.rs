//! Event-stream YAML AST builder and DoS-bounded JSON converter.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use saphyr_parser::{Event, Parser, ScalarStyle, Tag};
use serde_json::{Map, Value};

use crate::schema_shape::FieldShape;
use crate::yaml::scalar::{self, CoreTag, RawScalarStyle};
use crate::yaml::{MAX_NESTING_DEPTH, MAX_NODES, YamlError};

/// Maximum cumulative expanded scalar bytes allowed while converting a single YAML document.
const MAX_EXPANDED_BYTES: usize = 32 * 1024 * 1024;

/// Maximum resolved tag length accepted on a single event.
const MAX_TAG_LEN: usize = 256;

/// Maximum cumulative resolved tag bytes processed across a single document.
const MAX_TOTAL_TAG_BYTES: usize = 1024 * 1024;

type ShapeResolver<'a> = dyn Fn(Option<&str>) -> &'static FieldShape + 'a;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NodeId(usize);

#[derive(Debug)]
enum YamlNode {
    Scalar {
        raw: String,
        style: RawScalarStyle,
        tag: Option<CoreTag>,
    },
    Sequence(Vec<NodeId>),
    Mapping(Vec<(NodeId, NodeId)>),
    Alias(usize),
}

enum OpenFrame {
    Sequence {
        anchor_id: usize,
        items: Vec<NodeId>,
    },
    Mapping {
        anchor_id: usize,
        entries: Vec<(NodeId, NodeId)>,
        pending_key: Option<NodeId>,
    },
}

struct ParsedDocument {
    nodes: Vec<YamlNode>,
    anchors: HashMap<usize, NodeId>,
    root: Option<NodeId>,
}

impl ParsedDocument {
    fn node(&self, id: NodeId) -> &YamlNode {
        &self.nodes[id.0]
    }
}

struct ConvertState {
    active_anchors: HashSet<usize>,
    remaining_nodes: usize,
    // Separate budget so proxy-type peeking does not halve `MAX_NODES` for large subscriptions.
    remaining_lookup_nodes: usize,
    remaining_bytes: usize,
}

impl ConvertState {
    fn spend_node(&mut self) -> Result<(), YamlError> {
        if self.remaining_nodes == 0 {
            return Err(YamlError::new("YAML alias expansion limit exceeded"));
        }
        self.remaining_nodes -= 1;
        Ok(())
    }

    fn spend_lookup_node(&mut self) -> Result<(), YamlError> {
        if self.remaining_lookup_nodes == 0 {
            return Err(YamlError::new("YAML alias expansion limit exceeded"));
        }
        self.remaining_lookup_nodes -= 1;
        Ok(())
    }

    fn spend_bytes(&mut self, len: usize) -> Result<(), YamlError> {
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(len)
            .ok_or_else(|| YamlError::new("YAML expansion size limit exceeded"))?;
        Ok(())
    }
}

enum MapKey {
    Merge,
    Named(String),
}

pub(crate) fn parse_yaml_document(
    content: &str,
    shape_for_type: impl Fn(Option<&str>) -> &'static FieldShape,
) -> Result<Value, YamlError> {
    let doc = build_ast(content)?;
    let Some(root) = doc.root else {
        return Ok(Value::Null);
    };

    let mut state = ConvertState {
        active_anchors: HashSet::new(),
        remaining_nodes: MAX_NODES,
        remaining_lookup_nodes: MAX_NODES,
        remaining_bytes: MAX_EXPANDED_BYTES,
    };
    convert_root(&doc, root, &shape_for_type, &mut state, 0)
}

fn build_ast(content: &str) -> Result<ParsedDocument, YamlError> {
    let mut nodes = Vec::new();
    let mut anchors = HashMap::new();
    let mut frames: Vec<OpenFrame> = Vec::new();
    let mut root = None;
    let mut saw_document = false;
    let mut remaining_tag_bytes = MAX_TOTAL_TAG_BYTES;

    let parser = Parser::new_from_str(content).keep_tags(true);
    for event_result in parser {
        let (event, _span) = event_result.map_err(|err| YamlError::new(err.to_string()))?;
        match event {
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => {}
            Event::DocumentStart(_) => {
                if saw_document {
                    return Err(YamlError::new("multiple YAML documents are not supported"));
                }
                saw_document = true;
            }
            Event::Alias(anchor_id) => {
                let id = push_node(&mut nodes, YamlNode::Alias(anchor_id))?;
                attach_node(&mut frames, &mut root, id)?;
            }
            Event::Scalar(raw, style, anchor_id, tag) => {
                let core_tag = classify_tag(tag.as_ref(), &mut remaining_tag_bytes)?;
                let node = YamlNode::Scalar {
                    raw: raw.into_owned(),
                    style: map_scalar_style(style),
                    tag: core_tag,
                };
                let id = push_node(&mut nodes, node)?;
                register_anchor(&mut anchors, anchor_id, id);
                attach_node(&mut frames, &mut root, id)?;
            }
            Event::SequenceStart(anchor_id, tag) => {
                classify_tag(tag.as_ref(), &mut remaining_tag_bytes)?;
                if frames.len() >= MAX_NESTING_DEPTH {
                    return Err(YamlError::new("YAML nesting depth limit exceeded"));
                }
                frames.push(OpenFrame::Sequence {
                    anchor_id,
                    items: Vec::new(),
                });
            }
            Event::SequenceEnd => {
                let Some(OpenFrame::Sequence { anchor_id, items }) = frames.pop() else {
                    return Err(YamlError::new("unexpected YAML sequence end"));
                };
                let id = push_node(&mut nodes, YamlNode::Sequence(items))?;
                register_anchor(&mut anchors, anchor_id, id);
                attach_node(&mut frames, &mut root, id)?;
            }
            Event::MappingStart(anchor_id, tag) => {
                classify_tag(tag.as_ref(), &mut remaining_tag_bytes)?;
                if frames.len() >= MAX_NESTING_DEPTH {
                    return Err(YamlError::new("YAML nesting depth limit exceeded"));
                }
                frames.push(OpenFrame::Mapping {
                    anchor_id,
                    entries: Vec::new(),
                    pending_key: None,
                });
            }
            Event::MappingEnd => {
                let Some(OpenFrame::Mapping {
                    anchor_id,
                    entries,
                    pending_key,
                }) = frames.pop()
                else {
                    return Err(YamlError::new("unexpected YAML mapping end"));
                };
                if pending_key.is_some() {
                    return Err(YamlError::new("dangling YAML mapping key without value"));
                }
                let id = push_node(&mut nodes, YamlNode::Mapping(entries))?;
                register_anchor(&mut anchors, anchor_id, id);
                attach_node(&mut frames, &mut root, id)?;
            }
        }
    }

    if !frames.is_empty() {
        return Err(YamlError::new("unclosed YAML container"));
    }

    Ok(ParsedDocument {
        nodes,
        anchors,
        root,
    })
}

fn classify_tag(
    tag: Option<&Cow<'_, Tag>>,
    remaining_tag_bytes: &mut usize,
) -> Result<Option<CoreTag>, YamlError> {
    let Some(tag) = tag else {
        return Ok(None);
    };
    let tag_ref = tag.as_ref();
    let tag_len = tag_ref.handle.len().saturating_add(tag_ref.suffix.len());
    if tag_len > MAX_TAG_LEN {
        return Err(YamlError::new("YAML tag length limit exceeded"));
    }
    *remaining_tag_bytes = remaining_tag_bytes
        .checked_sub(tag_len)
        .ok_or_else(|| YamlError::new("YAML tag budget limit exceeded"))?;
    Ok(Some(CoreTag::from_saphyr(tag_ref)))
}

const fn map_scalar_style(style: ScalarStyle) -> RawScalarStyle {
    match style {
        ScalarStyle::Plain => RawScalarStyle::Plain,
        ScalarStyle::SingleQuoted
        | ScalarStyle::DoubleQuoted
        | ScalarStyle::Literal
        | ScalarStyle::Folded => RawScalarStyle::Text,
    }
}

fn push_node(nodes: &mut Vec<YamlNode>, node: YamlNode) -> Result<NodeId, YamlError> {
    if nodes.len() >= MAX_NODES {
        return Err(YamlError::new("YAML node count limit exceeded"));
    }
    let id = NodeId(nodes.len());
    nodes.push(node);
    Ok(id)
}

fn register_anchor(anchors: &mut HashMap<usize, NodeId>, anchor_id: usize, node_id: NodeId) {
    if anchor_id != 0 {
        anchors.insert(anchor_id, node_id);
    }
}

fn attach_node(
    frames: &mut [OpenFrame],
    root: &mut Option<NodeId>,
    node_id: NodeId,
) -> Result<(), YamlError> {
    match frames.last_mut() {
        Some(OpenFrame::Sequence { items, .. }) => items.push(node_id),
        Some(OpenFrame::Mapping {
            entries,
            pending_key,
            ..
        }) => {
            if let Some(key) = pending_key.take() {
                entries.push((key, node_id));
            } else {
                *pending_key = Some(node_id);
            }
        }
        None => {
            if root.is_some() {
                return Err(YamlError::new("multiple root values in YAML document"));
            }
            *root = Some(node_id);
        }
    }
    Ok(())
}

fn check_depth(depth: usize) -> Result<(), YamlError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(YamlError::new("YAML nesting depth limit exceeded"));
    }
    Ok(())
}

fn convert_root(
    doc: &ParsedDocument,
    node_id: NodeId,
    shape_for_type: &ShapeResolver<'_>,
    state: &mut ConvertState,
    depth: usize,
) -> Result<Value, YamlError> {
    with_resolved_node(doc, node_id, state, depth, |target_id, state, depth| {
        if let YamlNode::Mapping(_) = doc.node(target_id) {
            return convert_mapping(doc, target_id, None, Some(shape_for_type), state, depth);
        }
        convert_node_inner(doc, target_id, None, state, depth)
    })
}

fn convert_node(
    doc: &ParsedDocument,
    node_id: NodeId,
    shape: Option<&FieldShape>,
    state: &mut ConvertState,
    depth: usize,
) -> Result<Value, YamlError> {
    with_resolved_node(doc, node_id, state, depth, |target_id, state, depth| {
        convert_node_inner(doc, target_id, shape, state, depth)
    })
}

fn convert_node_inner(
    doc: &ParsedDocument,
    target_id: NodeId,
    shape: Option<&FieldShape>,
    state: &mut ConvertState,
    depth: usize,
) -> Result<Value, YamlError> {
    match doc.node(target_id) {
        YamlNode::Scalar { raw, style, tag } => {
            state.spend_bytes(raw.len())?;
            let preserve_string = shape.is_some_and(FieldShape::accepts_string);
            scalar::resolve_scalar(raw, *style, *tag, preserve_string)
        }
        YamlNode::Sequence(items) => {
            let element_shape = shape.and_then(FieldShape::array_element);
            let mut out = Vec::with_capacity(items.len());
            for &item_id in items {
                out.push(convert_node(doc, item_id, element_shape, state, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        YamlNode::Mapping(_) => convert_mapping(doc, target_id, shape, None, state, depth),
        YamlNode::Alias(_) => unreachable!("with_resolved_node resolves aliases"),
    }
}

fn convert_mapping(
    doc: &ParsedDocument,
    map_id: NodeId,
    shape: Option<&FieldShape>,
    root_shape_for_type: Option<&ShapeResolver<'_>>,
    state: &mut ConvertState,
    depth: usize,
) -> Result<Value, YamlError> {
    let YamlNode::Mapping(entries) = doc.node(map_id) else {
        unreachable!("caller verified mapping node");
    };

    let (key_shape, record_value_shape) = match shape {
        Some(FieldShape::Record { key, value }) => (Some(*key), Some(*value)),
        _ => (None, None),
    };

    let mut merges = Vec::new();
    let mut out = Map::new();
    for &(key_id, val_id) in entries {
        let key = match resolve_map_key(doc, key_id, key_shape, state, depth + 1)? {
            MapKey::Merge => {
                merges.push(val_id);
                continue;
            }
            MapKey::Named(name) => name,
        };
        let value = if let Some(shape_for_type) = root_shape_for_type
            && key == "proxies"
        {
            convert_proxies_value(doc, val_id, shape_for_type, state, depth + 1)?
        } else {
            let field_shape = record_value_shape.or_else(|| shape.and_then(|s| s.field(&key)));
            convert_node(doc, val_id, field_shape, state, depth + 1)?
        };
        if out.contains_key(&key) {
            return Err(YamlError::new(format!(
                "duplicate YAML mapping key \"{key}\""
            )));
        }
        out.insert(key, value);
    }

    for merge_id in merges {
        merge_into_map(
            doc,
            merge_id,
            shape,
            root_shape_for_type,
            &mut out,
            state,
            depth + 1,
        )?;
    }

    Ok(Value::Object(out))
}

fn convert_proxies_value(
    doc: &ParsedDocument,
    node_id: NodeId,
    shape_for_type: &ShapeResolver<'_>,
    state: &mut ConvertState,
    depth: usize,
) -> Result<Value, YamlError> {
    with_resolved_node(doc, node_id, state, depth, |target_id, state, depth| {
        let YamlNode::Sequence(items) = doc.node(target_id) else {
            return convert_node_inner(doc, target_id, None, state, depth);
        };
        let mut out = Vec::with_capacity(items.len());
        for &item_id in items {
            out.push(convert_proxy_item(
                doc,
                item_id,
                shape_for_type,
                state,
                depth + 1,
            )?);
        }
        Ok(Value::Array(out))
    })
}

fn convert_proxy_item(
    doc: &ParsedDocument,
    node_id: NodeId,
    shape_for_type: &ShapeResolver<'_>,
    state: &mut ConvertState,
    depth: usize,
) -> Result<Value, YamlError> {
    with_resolved_node(doc, node_id, state, depth, |target_id, state, depth| {
        if let YamlNode::Mapping(_) = doc.node(target_id) {
            let type_name = lookup_proxy_type(doc, target_id, state, depth)?;
            let shape = shape_for_type(type_name.as_deref());
            return convert_mapping(doc, target_id, Some(shape), None, state, depth);
        }
        convert_node_inner(doc, target_id, None, state, depth)
    })
}

fn lookup_proxy_type(
    doc: &ParsedDocument,
    map_id: NodeId,
    state: &mut ConvertState,
    depth: usize,
) -> Result<Option<String>, YamlError> {
    let YamlNode::Mapping(entries) = doc.node(map_id) else {
        return Ok(None);
    };
    let mut found = None;
    let mut merges = Vec::new();
    for &(key_id, val_id) in entries {
        enum KeyKind {
            Merge,
            Type,
            Other,
        }
        let kind = with_resolved_lookup_node(
            doc,
            key_id,
            state,
            depth + 1,
            |target_id, state, _depth| {
                let YamlNode::Scalar { raw, style, tag } = doc.node(target_id) else {
                    return Ok(KeyKind::Other);
                };
                if is_merge_scalar(raw, *style, *tag) {
                    return Ok(KeyKind::Merge);
                }
                if tag.is_none() {
                    return Ok(if raw == "type" {
                        KeyKind::Type
                    } else {
                        KeyKind::Other
                    });
                }
                state.spend_bytes(raw.len())?;
                let value = scalar::resolve_scalar(raw, *style, *tag, false)?;
                Ok(if matches!(value, Value::String(ref s) if s == "type") {
                    KeyKind::Type
                } else {
                    KeyKind::Other
                })
            },
        )?;
        match kind {
            KeyKind::Merge => merges.push(val_id),
            KeyKind::Type => found = Some(val_id),
            KeyKind::Other => {}
        }
    }
    if let Some(val_id) = found {
        return scalar_string_value(doc, val_id, state, depth + 1);
    }
    for merge_id in merges {
        if let Some(value) = lookup_type_in_merge(doc, merge_id, state, depth + 1)? {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

fn lookup_type_in_merge(
    doc: &ParsedDocument,
    node_id: NodeId,
    state: &mut ConvertState,
    depth: usize,
) -> Result<Option<String>, YamlError> {
    with_resolved_lookup_node(
        doc,
        node_id,
        state,
        depth,
        |target_id, state, depth| match doc.node(target_id) {
            YamlNode::Mapping(_) => lookup_proxy_type(doc, target_id, state, depth),
            YamlNode::Sequence(items) => {
                for &item_id in items {
                    let found = with_resolved_lookup_node(
                        doc,
                        item_id,
                        state,
                        depth + 1,
                        |m_id, state, depth| lookup_proxy_type(doc, m_id, state, depth),
                    )?;
                    if found.is_some() {
                        return Ok(found);
                    }
                }
                Ok(None)
            }
            _ => Ok(None),
        },
    )
}

fn scalar_string_value(
    doc: &ParsedDocument,
    node_id: NodeId,
    state: &mut ConvertState,
    depth: usize,
) -> Result<Option<String>, YamlError> {
    with_resolved_lookup_node(doc, node_id, state, depth, |target_id, state, _depth| {
        let YamlNode::Scalar { raw, style, tag } = doc.node(target_id) else {
            return Ok(None);
        };
        state.spend_bytes(raw.len())?;
        let value = scalar::resolve_scalar(raw, *style, *tag, false)?;
        Ok(match value {
            Value::String(s) => Some(s),
            _ => None,
        })
    })
}

fn merge_single_map(
    doc: &ParsedDocument,
    map_id: NodeId,
    shape: Option<&FieldShape>,
    root_shape_for_type: Option<&ShapeResolver<'_>>,
    out: &mut Map<String, Value>,
    state: &mut ConvertState,
    depth: usize,
) -> Result<(), YamlError> {
    let merged = convert_mapping(doc, map_id, shape, root_shape_for_type, state, depth)?;
    let Value::Object(merged_map) = merged else {
        unreachable!("convert_mapping returns Value::Object");
    };
    for (key, value) in merged_map {
        out.entry(key).or_insert(value);
    }
    Ok(())
}

fn merge_into_map(
    doc: &ParsedDocument,
    merge_id: NodeId,
    shape: Option<&FieldShape>,
    root_shape_for_type: Option<&ShapeResolver<'_>>,
    out: &mut Map<String, Value>,
    state: &mut ConvertState,
    depth: usize,
) -> Result<(), YamlError> {
    with_resolved_node(
        doc,
        merge_id,
        state,
        depth,
        |target_id, state, depth| match doc.node(target_id) {
            YamlNode::Mapping(_) => merge_single_map(
                doc,
                target_id,
                shape,
                root_shape_for_type,
                out,
                state,
                depth,
            ),
            YamlNode::Sequence(items) => {
                for &item_id in items {
                    with_resolved_node(
                        doc,
                        item_id,
                        state,
                        depth + 1,
                        |item_target, state, depth| {
                            let YamlNode::Mapping(_) = doc.node(item_target) else {
                                return Err(YamlError::new(
                                    "YAML merge key \"<<\" expects a mapping or sequence of mappings",
                                ));
                            };
                            merge_single_map(
                                doc,
                                item_target,
                                shape,
                                root_shape_for_type,
                                out,
                                state,
                                depth,
                            )
                        },
                    )?;
                }
                Ok(())
            }
            _ => Err(YamlError::new(
                "YAML merge key \"<<\" expects a mapping or sequence of mappings",
            )),
        },
    )
}

fn is_merge_scalar(raw: &str, style: RawScalarStyle, tag: Option<CoreTag>) -> bool {
    matches!(tag, Some(CoreTag::Merge))
        || (tag.is_none() && matches!(style, RawScalarStyle::Plain) && raw.as_bytes() == b"<<")
}

fn resolve_map_key(
    doc: &ParsedDocument,
    key_id: NodeId,
    key_shape: Option<&FieldShape>,
    state: &mut ConvertState,
    depth: usize,
) -> Result<MapKey, YamlError> {
    with_resolved_node(doc, key_id, state, depth, |target_id, state, _depth| {
        let YamlNode::Scalar { raw, style, tag } = doc.node(target_id) else {
            return Err(YamlError::new(
                "non-scalar YAML mapping key is not supported",
            ));
        };
        if is_merge_scalar(raw, *style, *tag) {
            return Ok(MapKey::Merge);
        }
        state.spend_bytes(raw.len())?;
        let preserve_string = key_shape.is_some_and(FieldShape::accepts_string);
        let value = scalar::resolve_scalar(raw, *style, *tag, preserve_string)?;
        let key = match value {
            Value::String(s) => s,
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Null => "null".to_owned(),
            Value::Array(_) | Value::Object(_) => unreachable!("scalar resolves to primitive"),
        };
        Ok(MapKey::Named(key))
    })
}

fn with_resolved_node<R>(
    doc: &ParsedDocument,
    node_id: NodeId,
    state: &mut ConvertState,
    depth: usize,
    f: impl FnOnce(NodeId, &mut ConvertState, usize) -> Result<R, YamlError>,
) -> Result<R, YamlError> {
    with_resolved_node_with(doc, node_id, state, depth, ConvertState::spend_node, f)
}

fn with_resolved_lookup_node<R>(
    doc: &ParsedDocument,
    node_id: NodeId,
    state: &mut ConvertState,
    depth: usize,
    f: impl FnOnce(NodeId, &mut ConvertState, usize) -> Result<R, YamlError>,
) -> Result<R, YamlError> {
    with_resolved_node_with(
        doc,
        node_id,
        state,
        depth,
        ConvertState::spend_lookup_node,
        f,
    )
}

fn with_resolved_node_with<R>(
    doc: &ParsedDocument,
    mut node_id: NodeId,
    state: &mut ConvertState,
    mut depth: usize,
    spend: fn(&mut ConvertState) -> Result<(), YamlError>,
    f: impl FnOnce(NodeId, &mut ConvertState, usize) -> Result<R, YamlError>,
) -> Result<R, YamlError> {
    let mut pushed_anchors = Vec::new();
    let result = loop {
        if let Err(err) = check_depth(depth) {
            break Err(err);
        }
        if let Err(err) = spend(state) {
            break Err(err);
        }
        match doc.node(node_id) {
            YamlNode::Alias(anchor_id) => {
                let anchor_id = *anchor_id;
                let Some(&target_id) = doc.anchors.get(&anchor_id) else {
                    break Err(YamlError::new("unknown YAML alias"));
                };
                if !state.active_anchors.insert(anchor_id) {
                    break Err(YamlError::new("cyclic YAML alias detected"));
                }
                pushed_anchors.push(anchor_id);
                node_id = target_id;
                depth += 1;
            }
            _ => break f(node_id, state, depth),
        }
    };

    for anchor_id in pushed_anchors {
        state.active_anchors.remove(&anchor_id);
    }
    result
}
