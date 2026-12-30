//! Shared bidirectional helpers for upstream sing-box and Hiddify JSON codecs.

pub(crate) mod dial;
pub(crate) mod protocols;
pub(crate) mod tls;
pub(crate) mod transport;

use std::cell::RefCell;
use std::time::Duration;

use serde::ser::{Serialize, SerializeMap as _, SerializeSeq as _, Serializer};
use serde_json::{Map, Number, Value};

use crate::formats::{EmitOptions, EmitOutput, ParseOutput, TranspileError};
use crate::ir::{
    IrDocument, IrNode, IrProtocol, PortRange, RangeOrInt, Transport, VlessProxy, VmessProxy,
};
use crate::passes::chains;
use crate::wire::helpers::{self, FieldError};
use crate::wire::yaml;

/// Non-egress sing-box outbound types skipped silently during parsing.
const SKIPPED_OUTBOUND_TYPES: &[&str] = &["selector", "urltest", "dns"];

/// Dialect extension hooks differentiating strict upstream sing-box from Hiddify.
pub(crate) trait DialectHooks {
    /// Human-readable dialect name used in warnings and errors.
    fn dialect_name(&self) -> &'static str;

    /// Parses a dialect-specific outbound `type` not present in upstream sing-box.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] when the outbound type is unsupported or malformed.
    fn parse_ext_outbound(
        &self,
        outbound_type: &str,
        obj: &Map<String, Value>,
    ) -> Result<IrNode, FieldError> {
        let _ = obj;
        Err(FieldError::new(format!(
            "{} does not support outbound type \"{outbound_type}\"",
            self.dialect_name()
        )))
    }

    /// Parses a dialect-specific endpoint `type` not present in upstream sing-box.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] when the endpoint type is unsupported or malformed.
    fn parse_ext_endpoint(
        &self,
        endpoint_type: &str,
        obj: &Map<String, Value>,
    ) -> Result<IrNode, FieldError> {
        let _ = obj;
        Err(FieldError::new(format!(
            "{} does not support endpoint type \"{endpoint_type}\"",
            self.dialect_name()
        )))
    }

    /// Parses VLESS `encryption`, rejecting it in dialects that do not support it.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] when encryption is unsupported or malformed.
    fn parse_vless_encryption(&self, raw: &str) -> Result<Option<String>, FieldError> {
        if raw.is_empty() || raw == "none" {
            return Ok(None);
        }
        Err(FieldError::new(format!(
            "{} does not support VLESS encryption",
            self.dialect_name()
        )))
    }

    /// Parses a dialect-specific VLESS transport (such as `xhttp`).
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] when the transport is unsupported or malformed.
    fn parse_vless_transport(
        &self,
        transport_type: &str,
        obj: &Map<String, Value>,
    ) -> Result<Transport, FieldError> {
        let _ = obj;
        Err(FieldError::new(format!(
            "{} does not support VLESS transport \"{transport_type}\"",
            self.dialect_name()
        )))
    }

    /// Parses a dialect-specific VMess transport and optional `finalmask`.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] when the transport or `finalmask` is unsupported or malformed.
    fn parse_vmess_transport(
        &self,
        transport_type: &str,
        transport_obj: &Map<String, Value>,
        finalmask_obj: Option<&Map<String, Value>>,
    ) -> Result<Transport, FieldError> {
        let _ = (transport_obj, finalmask_obj);
        Err(FieldError::new(format!(
            "{} does not support VMess transport \"{transport_type}\"",
            self.dialect_name()
        )))
    }

    /// Rejects or validates `finalmask` on non-kcp outbounds.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] when `finalmask` is unsupported in this dialect.
    fn reject_finalmask(&self) -> Result<(), FieldError> {
        Err(FieldError::new(format!(
            "{} does not support finalmask",
            self.dialect_name()
        )))
    }

    /// Emits a dialect-specific outbound protocol not present in upstream sing-box.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] when the protocol is unsupported or invalid.
    fn emit_ext_outbound(
        &self,
        node: &IrNode,
        options: &EmitOptions,
    ) -> Result<Map<String, Value>, FieldError> {
        let _ = options;
        Err(FieldError::new(format!(
            "{} does not support outbound protocol \"{}\"",
            self.dialect_name(),
            node.protocol.protocol_name()
        )))
    }

    /// Emits an AmneziaWG endpoint (`WireGuardProxy` with `awg: Some(_)`).
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] when AmneziaWG is unsupported or invalid.
    fn emit_awg_endpoint(
        &self,
        node: &IrNode,
        options: &EmitOptions,
    ) -> Result<Map<String, Value>, FieldError> {
        let _ = (node, options);
        Err(FieldError::new(format!(
            "{} does not support AmneziaWG",
            self.dialect_name()
        )))
    }

    /// Validates or transforms VLESS `encryption` during emission.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] when encryption is unsupported in this dialect.
    fn emit_vless_encryption(&self, encryption: &str) -> Result<Option<String>, FieldError> {
        if encryption.is_empty() || encryption == "none" {
            return Ok(None);
        }
        Err(FieldError::new(format!(
            "{} does not support VLESS encryption",
            self.dialect_name()
        )))
    }

    /// Emits a dialect-specific VLESS transport (such as `xhttp`).
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] when the transport is unsupported or invalid.
    fn emit_vless_transport(
        &self,
        vless: &VlessProxy,
        transport: &Transport,
    ) -> Result<Value, FieldError> {
        let _ = vless;
        Err(FieldError::new(format!(
            "{} does not support VLESS transport \"{}\"",
            self.dialect_name(),
            transport_name(transport)
        )))
    }

    /// Emits a dialect-specific VMess transport and optional `finalmask`.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] when the transport is unsupported or invalid.
    fn emit_vmess_transport(
        &self,
        vmess: &VmessProxy,
        transport: &Transport,
    ) -> Result<(Value, Option<Value>), FieldError> {
        let _ = vmess;
        Err(FieldError::new(format!(
            "{} does not support VMess transport \"{}\"",
            self.dialect_name(),
            transport_name(transport)
        )))
    }
}

pub(crate) const fn transport_name(transport: &Transport) -> &'static str {
    match transport {
        Transport::RawHttp(_) | Transport::H2(_) => "http",
        Transport::Ws(_) => "ws",
        Transport::HttpUpgrade(_) => "httpupgrade",
        Transport::Grpc(_) => "grpc",
        Transport::Xhttp(_) => "xhttp",
        Transport::Mkcp(_) => "kcp",
    }
}

/// Parses a sing-box or Hiddify configuration document into canonical IR.
///
/// # Errors
///
/// Returns [`TranspileError`] when JSON/YAML parsing fails or the root lacks `outbounds` and
/// `endpoints`.
pub(crate) fn parse_config<H: DialectHooks>(
    content: &str,
    source: &str,
    hooks: &H,
) -> Result<ParseOutput, TranspileError> {
    let parsed = yaml::parse_document(content, source)?;
    parse_value(&parsed, hooks)
}

/// Parses an already-decoded sing-box or Hiddify JSON/YAML value into canonical IR.
///
/// # Errors
///
/// Returns [`TranspileError`] when the root lacks `outbounds` and `endpoints` or is not an object.
pub(crate) fn parse_value<H: DialectHooks>(
    parsed: &Value,
    hooks: &H,
) -> Result<ParseOutput, TranspileError> {
    let root = parsed
        .as_object()
        .ok_or_else(|| TranspileError::invalid("configuration root must be an object"))?;

    let outbounds = root.get("outbounds").filter(|v| !v.is_null());
    let endpoints = root.get("endpoints").filter(|v| !v.is_null());
    if outbounds.is_none() && endpoints.is_none() {
        return Err(TranspileError::invalid(
            "configuration must contain \"outbounds\" or \"endpoints\"",
        ));
    }

    let mut nodes = Vec::new();
    let mut warnings = Vec::new();

    if let Some(raw_outbounds) = outbounds {
        let arr = raw_outbounds
            .as_array()
            .ok_or_else(|| FieldError::field("outbounds", "expected array"))?;
        for (idx, item) in arr.iter().enumerate() {
            let Some(obj) = item.as_object() else {
                warnings.push(format!("skipped outbounds.{idx}: expected object"));
                continue;
            };
            let tag_hint = obj
                .get("tag")
                .and_then(Value::as_str)
                .map_or_else(|| format!("outbounds.{idx}"), str::to_owned);
            let outbound_type = match helpers::required_str(obj, "type", "type") {
                Ok(t) => t,
                Err(err) => {
                    warnings.push(format!("skipped outbound \"{tag_hint}\": {err}"));
                    continue;
                }
            };
            if SKIPPED_OUTBOUND_TYPES.contains(&outbound_type) {
                continue;
            }
            if obj.get("finalmask").is_some_and(|v| !v.is_null()) && outbound_type != "vmess" {
                match hooks.reject_finalmask() {
                    Ok(()) => {}
                    Err(err) => {
                        warnings.push(format!("skipped outbound \"{tag_hint}\": {err}"));
                        continue;
                    }
                }
            }
            match protocols::parse_outbound(outbound_type, obj, hooks) {
                Ok(node) => nodes.push(node),
                Err(err) => warnings.push(format!("skipped outbound \"{tag_hint}\": {err}")),
            }
        }
    }

    if let Some(raw_endpoints) = endpoints {
        let arr = raw_endpoints
            .as_array()
            .ok_or_else(|| FieldError::field("endpoints", "expected array"))?;
        for (idx, item) in arr.iter().enumerate() {
            let Some(obj) = item.as_object() else {
                warnings.push(format!("skipped endpoints.{idx}: expected object"));
                continue;
            };
            let tag_hint = obj
                .get("tag")
                .and_then(Value::as_str)
                .map_or_else(|| format!("endpoints.{idx}"), str::to_owned);
            let endpoint_type = match helpers::required_str(obj, "type", "type") {
                Ok(t) => t,
                Err(err) => {
                    warnings.push(format!("skipped endpoint \"{tag_hint}\": {err}"));
                    continue;
                }
            };
            match protocols::parse_endpoint(endpoint_type, obj, hooks) {
                Ok(node) => nodes.push(node),
                Err(err) => warnings.push(format!("skipped endpoint \"{tag_hint}\": {err}")),
            }
        }
    }

    chains::mark_auxiliary_shadowtls(&mut nodes);

    Ok(ParseOutput {
        document: IrDocument { nodes },
        warnings,
    })
}

const fn is_endpoint_protocol(protocol: &IrProtocol) -> bool {
    matches!(
        protocol,
        IrProtocol::WireGuard(_) | IrProtocol::Tailscale(_) | IrProtocol::OpenVpn(_)
    )
}

struct OutboundStream<'a, H> {
    nodes: &'a [IrNode],
    options: &'a EmitOptions,
    hooks: &'a H,
    endpoint_indices: &'a RefCell<Vec<usize>>,
    warnings: &'a RefCell<Vec<String>>,
}

impl<H: DialectHooks> Serialize for OutboundStream<'_, H> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(None)?;
        let mut endpoint_indices = self.endpoint_indices.borrow_mut();
        let mut warnings = self.warnings.borrow_mut();
        for (idx, node) in self.nodes.iter().enumerate() {
            if is_endpoint_protocol(&node.protocol) {
                endpoint_indices.push(idx);
                continue;
            }
            match protocols::emit_node(node, self.options, self.hooks) {
                Ok(map) => seq.serialize_element(&map)?,
                Err(err) => warnings.push(format!("skipped outbound \"{}\": {err}", node.tag)),
            }
        }
        seq.end()
    }
}

struct EndpointStream<'a, H> {
    nodes: &'a [IrNode],
    indices: &'a [usize],
    first: RefCell<Option<Map<String, Value>>>,
    options: &'a EmitOptions,
    hooks: &'a H,
    warnings: &'a RefCell<Vec<String>>,
}

impl<H: DialectHooks> Serialize for EndpointStream<'_, H> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(None)?;
        if let Some(first_map) = self.first.borrow_mut().take() {
            seq.serialize_element(&first_map)?;
        }
        let mut warnings = self.warnings.borrow_mut();
        for &idx in self.indices {
            let node = &self.nodes[idx];
            match protocols::emit_node(node, self.options, self.hooks) {
                Ok(map) => seq.serialize_element(&map)?,
                Err(err) => warnings.push(format!("skipped endpoint \"{}\": {err}", node.tag)),
            }
        }
        seq.end()
    }
}

/// Emits canonical IR as pretty-printed sing-box or Hiddify JSON containing only outbounds
/// (and `endpoints` when non-empty), streaming one node object at a time.
///
/// # Errors
///
/// Returns [`TranspileError`] when JSON serialization fails.
pub(crate) fn emit_config<H: DialectHooks>(
    doc: &IrDocument,
    options: &EmitOptions,
    hooks: &H,
) -> Result<EmitOutput, TranspileError> {
    let warnings = RefCell::new(Vec::new());
    let endpoint_indices = RefCell::new(Vec::new());
    let mut buf = Vec::new();
    let mut ser = serde_json::Serializer::pretty(&mut buf);
    let ser_err = |err: serde_json::Error| {
        TranspileError::invalid(format!("failed to serialize JSON: {err}"))
    };

    let mut root = ser.serialize_map(None).map_err(ser_err)?;
    root.serialize_entry(
        "outbounds",
        &OutboundStream {
            nodes: &doc.nodes,
            options,
            hooks,
            endpoint_indices: &endpoint_indices,
            warnings: &warnings,
        },
    )
    .map_err(ser_err)?;

    let ep_indices = endpoint_indices.into_inner();
    if !ep_indices.is_empty() {
        let mut first_valid = None;
        let mut rest_start = ep_indices.len();
        for (pos, &idx) in ep_indices.iter().enumerate() {
            let node = &doc.nodes[idx];
            match protocols::emit_node(node, options, hooks) {
                Ok(map) => {
                    first_valid = Some(map);
                    rest_start = pos + 1;
                    break;
                }
                Err(err) => warnings
                    .borrow_mut()
                    .push(format!("skipped endpoint \"{}\": {err}", node.tag)),
            }
        }
        if let Some(first_map) = first_valid {
            root.serialize_entry(
                "endpoints",
                &EndpointStream {
                    nodes: &doc.nodes,
                    indices: &ep_indices[rest_start..],
                    first: RefCell::new(Some(first_map)),
                    options,
                    hooks,
                    warnings: &warnings,
                },
            )
            .map_err(ser_err)?;
        }
    }

    serde::ser::SerializeMap::end(root).map_err(ser_err)?;
    let content = String::from_utf8(buf)
        .map_err(|err| TranspileError::invalid(format!("invalid UTF-8 output: {err}")))?;
    Ok(EmitOutput {
        content,
        warnings: warnings.into_inner(),
    })
}

pub(crate) fn insert_str(out: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    helpers::insert_if_some(out, key, value.map(|s| Value::String(s.to_owned())));
}

pub(crate) fn insert_bool(out: &mut Map<String, Value>, key: &str, value: Option<bool>) {
    helpers::insert_if_some(out, key, value.map(Value::Bool));
}

pub(crate) fn insert_true(out: &mut Map<String, Value>, key: &str, value: Option<bool>) {
    if value == Some(true) {
        out.insert(key.to_owned(), Value::Bool(true));
    }
}

pub(crate) fn insert_string_array(out: &mut Map<String, Value>, key: &str, values: &[String]) {
    if !values.is_empty() {
        out.insert(
            key.to_owned(),
            Value::Array(values.iter().cloned().map(Value::String).collect()),
        );
    }
}

pub(crate) fn optional_non_empty_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<&'a str>, FieldError> {
    Ok(helpers::optional_str(map, key, path)?.filter(|s| !s.is_empty()))
}

pub(crate) fn required_non_empty_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<&'a str, FieldError> {
    optional_non_empty_str(map, key, path)?
        .ok_or_else(|| FieldError::field(path, "expected non-empty string"))
}

pub(crate) fn optional_enum_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    path: &str,
    allowed: &[&str],
) -> Result<Option<&'a str>, FieldError> {
    let Some(value) = helpers::optional_str(map, key, path)? else {
        return Ok(None);
    };
    if allowed.contains(&value) {
        Ok(Some(value))
    } else {
        Err(FieldError::field(
            path,
            format!("unsupported value \"{value}\""),
        ))
    }
}

pub(crate) fn optional_range_or_int(
    map: &Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<RangeOrInt>, FieldError> {
    let Some(value) = map.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match value {
        Value::Number(_) => {
            let num = helpers::parse_u64_exact(value)
                .ok_or_else(|| FieldError::field(path, "expected non-negative integer"))?;
            Ok(Some(RangeOrInt::Int(num)))
        }
        Value::String(s) => Ok(Some(RangeOrInt::Range(s.clone()))),
        _ => Err(FieldError::field(path, "expected string or integer")),
    }
}

pub(crate) fn range_or_int_to_value(value: &RangeOrInt) -> Value {
    match value {
        RangeOrInt::Int(n) => Value::Number(Number::from(*n)),
        RangeOrInt::Range(s) => Value::String(s.clone()),
    }
}

/// Parses a Go-style duration string (such as `"10s"`, `"1m30s"`, `"500ms"`, `"1.5s"`).
///
/// # Errors
///
/// Returns [`FieldError`] when the syntax is invalid, negative, or overflows `Duration`.
pub(crate) fn parse_duration(raw: &str, path: &str) -> Result<Duration, FieldError> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(FieldError::field(path, "empty duration string"));
    }
    let bytes = text.as_bytes();
    let mut pos = 0_usize;
    let mut total_nanos = 0_u128;

    while pos < bytes.len() {
        let num_start = pos;
        let mut seen_dot = false;
        while pos < bytes.len() {
            let ch = bytes[pos];
            if ch.is_ascii_digit() {
                pos += 1;
            } else if ch == b'.' && !seen_dot {
                seen_dot = true;
                pos += 1;
            } else {
                break;
            }
        }
        let num_str = &text[num_start..pos];
        if num_str.is_empty() || num_str == "." {
            return Err(FieldError::field(
                path,
                format!("invalid duration \"{raw}\""),
            ));
        }

        let unit_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_alphabetic() {
            pos += 1;
        }
        let unit = &text[unit_start..pos];
        let unit_nanos: u128 = match unit {
            "ns" => 1,
            "us" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => {
                return Err(FieldError::field(
                    path,
                    format!("unsupported duration unit \"{unit}\" in \"{raw}\""),
                ));
            }
        };

        let (whole_str, frac_str) = num_str.split_once('.').unwrap_or((num_str, ""));
        let whole = if whole_str.is_empty() {
            0_u128
        } else {
            whole_str
                .parse::<u128>()
                .map_err(|_| FieldError::field(path, format!("invalid duration \"{raw}\"")))?
        };
        let mut part = whole
            .checked_mul(unit_nanos)
            .ok_or_else(|| FieldError::field(path, format!("duration overflow in \"{raw}\"")))?;

        if !frac_str.is_empty() {
            let mut scale = 1_u128;
            let mut frac_val = 0_u128;
            for &b in frac_str.as_bytes() {
                if scale < 1_000_000_000_000_000 {
                    scale *= 10;
                    frac_val = frac_val * 10 + u128::from(b - b'0');
                }
            }
            let frac_nanos = frac_val
                .checked_mul(unit_nanos)
                .map(|v| v / scale)
                .ok_or_else(|| {
                    FieldError::field(path, format!("duration overflow in \"{raw}\""))
                })?;
            part = part.checked_add(frac_nanos).ok_or_else(|| {
                FieldError::field(path, format!("duration overflow in \"{raw}\""))
            })?;
        }

        total_nanos = total_nanos
            .checked_add(part)
            .ok_or_else(|| FieldError::field(path, format!("duration overflow in \"{raw}\"")))?;
    }

    let secs = u64::try_from(total_nanos / 1_000_000_000)
        .map_err(|_| FieldError::field(path, format!("duration overflow in \"{raw}\"")))?;
    let nanos = u32::try_from(total_nanos % 1_000_000_000)
        .map_err(|_| FieldError::field(path, format!("duration overflow in \"{raw}\"")))?;
    Ok(Duration::new(secs, nanos))
}

/// Formats a [`Duration`] as a sing-box seconds string (`"10s"`, `"1.5s"`).
pub(crate) fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    let nanos = duration.subsec_nanos();
    if nanos == 0 {
        return format!("{secs}s");
    }
    let frac = format!("{nanos:09}");
    let trimmed = frac.trim_end_matches('0');
    format!("{secs}.{trimmed}s")
}

/// Formats milliseconds as a sing-box seconds string (`10000` -> `"10s"`, `1500` -> `"1.5s"`).
pub(crate) fn format_ms_as_seconds(ms: u64) -> String {
    format_duration(Duration::from_millis(ms))
}

/// Parses a sing-box colon-separated port range (`"start:end"` or single `"port"`).
///
/// # Errors
///
/// Returns [`FieldError`] when the port numbers are invalid or reversed.
pub(crate) fn parse_port_range_colon(raw: &str, path: &str) -> Result<PortRange, FieldError> {
    let trimmed = raw.trim();
    let (start_str, end_str) = trimmed.split_once(':').unwrap_or((trimmed, trimmed));
    parse_port_range_pair(start_str, end_str, path)
}

/// Parses a dash-separated port range (`"start-end"`).
///
/// # Errors
///
/// Returns [`FieldError`] when the syntax is invalid, out of `1..=65535`, or reversed.
pub(crate) fn parse_port_range_dash(raw: &str, path: &str) -> Result<PortRange, FieldError> {
    let Some((start_str, end_str)) = raw.split_once('-') else {
        return Err(FieldError::field(
            path,
            format!("invalid port range \"{raw}\" (expected start-end)"),
        ));
    };
    parse_port_range_pair(start_str, end_str, path)
}

fn parse_port_range_pair(
    start_str: &str,
    end_str: &str,
    path: &str,
) -> Result<PortRange, FieldError> {
    let start = parse_port_str(start_str, path)?;
    let end = parse_port_str(end_str, path)?;
    if start > end {
        return Err(FieldError::field(
            path,
            format!("port range start {start} exceeds end {end}"),
        ));
    }
    Ok(PortRange { start, end })
}

fn parse_port_str(raw: &str, path: &str) -> Result<u16, FieldError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FieldError::field(path, format!("invalid port \"{raw}\"")));
    }
    raw.parse::<u16>()
        .ok()
        .filter(|&port| port >= 1)
        .ok_or_else(|| FieldError::field(path, format!("port \"{raw}\" out of range 1..=65535")))
}
