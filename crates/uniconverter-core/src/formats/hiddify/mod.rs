//! Standalone Hiddify sing-box fork JSON codec.
//!
//! Reuses shared upstream helpers from [`crate::formats::singbox_common`] while implementing
//! Hiddify-specific protocols (`mieru`, `sudoku`, `shadowquic`, `trusttunnel`, `masque`, `awg`)
//! and extensions (VLESS `encryption`, `xhttp`, `vmess` `kcp` + `finalmask`).

mod awg;
mod protocols;
mod vless_xhttp;
mod vmess_kcp;

use serde_json::{Map, Value};

use crate::formats::singbox_common::{self, DialectHooks, transport_name};
use crate::formats::{EmitOptions, EmitOutput, ParseOutput, TranspileError};
use crate::ir::{IrDocument, IrNode, IrProtocol, Transport, VlessProxy, VmessProxy};
use crate::wire::helpers::FieldError;

struct HiddifyHooks;

impl DialectHooks for HiddifyHooks {
    fn dialect_name(&self) -> &'static str {
        "hiddify"
    }

    fn parse_ext_outbound(
        &self,
        outbound_type: &str,
        obj: &Map<String, Value>,
    ) -> Result<IrNode, FieldError> {
        protocols::parse_ext_outbound(outbound_type, obj)
    }

    fn parse_ext_endpoint(
        &self,
        endpoint_type: &str,
        obj: &Map<String, Value>,
    ) -> Result<IrNode, FieldError> {
        match endpoint_type {
            "awg" => awg::parse_awg(obj),
            other => Err(FieldError::new(format!(
                "hiddify does not support endpoint type \"{other}\""
            ))),
        }
    }

    fn parse_vless_encryption(&self, raw: &str) -> Result<Option<String>, FieldError> {
        Ok((!raw.is_empty() && raw != "none").then(|| raw.to_owned()))
    }

    fn parse_vless_transport(
        &self,
        transport_type: &str,
        obj: &Map<String, Value>,
    ) -> Result<Transport, FieldError> {
        match transport_type {
            "xhttp" => vless_xhttp::parse_xhttp(obj),
            other => Err(FieldError::field(
                "transport.type",
                format!("hiddify does not support VLESS transport \"{other}\""),
            )),
        }
    }

    fn parse_vmess_transport(
        &self,
        transport_type: &str,
        transport_obj: &Map<String, Value>,
        finalmask_obj: Option<&Map<String, Value>>,
    ) -> Result<Transport, FieldError> {
        match transport_type {
            "kcp" => vmess_kcp::parse_kcp(transport_obj, finalmask_obj),
            other => Err(FieldError::field(
                "transport.type",
                format!("hiddify does not support VMess transport \"{other}\""),
            )),
        }
    }

    fn emit_ext_outbound(
        &self,
        node: &IrNode,
        options: &EmitOptions,
    ) -> Result<Map<String, Value>, FieldError> {
        protocols::emit_ext_outbound(node, options)
    }

    fn emit_awg_endpoint(
        &self,
        node: &IrNode,
        options: &EmitOptions,
    ) -> Result<Map<String, Value>, FieldError> {
        let IrProtocol::WireGuard(wg) = &node.protocol else {
            return Err(FieldError::new("expected WireGuard/AmneziaWG node"));
        };
        awg::emit_awg(node, wg, options)
    }

    fn emit_vless_encryption(&self, encryption: &str) -> Result<Option<String>, FieldError> {
        Ok((!encryption.is_empty() && encryption != "none").then(|| encryption.to_owned()))
    }

    fn emit_vless_transport(
        &self,
        vless: &VlessProxy,
        transport: &Transport,
    ) -> Result<Value, FieldError> {
        match transport {
            Transport::Xhttp(xhttp) => vless_xhttp::emit_xhttp(vless, xhttp),
            other => Err(FieldError::new(format!(
                "hiddify does not support VLESS transport \"{}\"",
                transport_name(other)
            ))),
        }
    }

    fn emit_vmess_transport(
        &self,
        _vmess: &VmessProxy,
        transport: &Transport,
    ) -> Result<(Value, Option<Value>), FieldError> {
        match transport {
            Transport::Mkcp(kcp) => {
                let (transport_val, finalmask_val) = vmess_kcp::emit_kcp(kcp);
                Ok((transport_val, Some(finalmask_val)))
            }
            other => Err(FieldError::new(format!(
                "hiddify does not support VMess transport \"{}\"",
                transport_name(other)
            ))),
        }
    }
}

/// Parses a Hiddify configuration into canonical IR.
///
/// # Errors
///
/// Returns [`TranspileError`] when document parsing fails or the root lacks `outbounds` and
/// `endpoints`.
pub(crate) fn parse(content: &str, source: &str) -> Result<ParseOutput, TranspileError> {
    singbox_common::parse_config(content, source, &HiddifyHooks)
}

/// Parses an already-decoded Hiddify configuration value into canonical IR.
pub(crate) fn parse_value(value: &Value) -> Result<ParseOutput, TranspileError> {
    singbox_common::parse_value(value, &HiddifyHooks)
}

/// Emits canonical IR as Hiddify JSON (`outbounds`, plus `endpoints` when non-empty).
///
/// # Errors
///
/// Returns [`TranspileError`] when JSON serialization fails.
pub(crate) fn emit(doc: &IrDocument, options: &EmitOptions) -> Result<EmitOutput, TranspileError> {
    singbox_common::emit_config(doc, options, &HiddifyHooks)
}
