//! Top-level Clash YAML and JSON emitter over canonical IR.

mod basic;
mod ext;
mod shadowsocks;
mod tls_stream;
mod v2ray;

use std::collections::HashSet;

use serde_json::Value;

use crate::formats::{EmitOptions, EmitOutput, TranspileError};
use crate::ir::{IrDocument, IrNode, IrProtocol};
use crate::passes::chains::{self, ChainItem};
use crate::wire::yaml_emit;

struct ProxyStreamWriter {
    json: bool,
    emitted: usize,
    content: String,
}

impl ProxyStreamWriter {
    const fn new(json: bool) -> Self {
        Self {
            json,
            emitted: 0,
            content: String::new(),
        }
    }

    fn write_proxy(&mut self, value: Value) -> Result<(), TranspileError> {
        if self.emitted == 0 {
            self.content.push_str(if self.json {
                "{\n  \"proxies\": [\n"
            } else {
                "proxies:\n"
            });
        } else if self.json {
            self.content.push_str(",\n");
        }

        if self.json {
            let entry = serde_json::to_string_pretty(&value).map_err(|err| {
                TranspileError::invalid(format!("failed to serialize Clash JSON: {err}"))
            })?;
            for (idx, line) in entry.lines().enumerate() {
                if idx > 0 {
                    self.content.push('\n');
                }
                self.content.push_str("    ");
                self.content.push_str(line);
            }
        } else {
            let entry = yaml_emit::emit_yaml(&Value::Array(vec![value]));
            for line in entry.lines() {
                self.content.push_str("  ");
                self.content.push_str(line);
                self.content.push('\n');
            }
        }
        self.emitted += 1;
        Ok(())
    }

    fn finish(mut self) -> String {
        if self.emitted == 0 {
            return if self.json {
                "{\n  \"proxies\": []\n}".to_owned()
            } else {
                "proxies: []\n".to_owned()
            };
        }
        if self.json {
            self.content.push_str("\n  ]\n}");
        }
        self.content
    }
}

/// Emits `doc` as `{ "proxies": [...] }` in 2-space YAML or pretty JSON.
pub(super) fn emit_document(
    doc: &IrDocument,
    options: &EmitOptions,
) -> Result<EmitOutput, TranspileError> {
    let view = chains::fold_inline_shadowtls(doc);
    let unfolded_tags: HashSet<&str> = view
        .unfolded_shadowtls
        .iter()
        .map(|node| node.tag.as_str())
        .collect();

    let mut writer = ProxyStreamWriter::new(options.clash_json);
    let mut warnings = Vec::new();

    for item in view.items {
        let emitted_value = match item {
            ChainItem::InlineShadowTls(pair) => {
                if let Some(detour) = pair.shadowtls.dial.detour.as_deref()
                    && unfolded_tags.contains(detour)
                {
                    warnings.push(format!(
                        "proxy \"{}\": skipped because detour \"{detour}\" is an unfolded ShadowTLS node",
                        pair.shadowsocks.tag
                    ));
                    continue;
                }
                shadowsocks::emit_folded_shadowtls(pair.shadowsocks, pair.shadowtls, &mut warnings)
            }
            ChainItem::Standalone(node) => {
                if matches!(node.protocol, IrProtocol::ShadowTls(_)) {
                    warnings.push(format!(
                        "proxy \"{}\": skipped standalone ShadowTLS node (Clash has no standalone shadow-tls proxy type)",
                        node.tag
                    ));
                    continue;
                }
                if let Some(detour) = node.dial.detour.as_deref()
                    && unfolded_tags.contains(detour)
                {
                    warnings.push(format!(
                        "proxy \"{}\": skipped because detour \"{detour}\" is an unfolded ShadowTLS node",
                        node.tag
                    ));
                    continue;
                }
                emit_standalone(node, &mut warnings)
            }
        };
        if let Some(value) = emitted_value {
            writer.write_proxy(value)?;
        }
    }

    Ok(EmitOutput {
        content: writer.finish(),
        warnings,
    })
}

fn emit_standalone(node: &IrNode, warnings: &mut Vec<String>) -> Option<Value> {
    match &node.protocol {
        IrProtocol::Direct => Some(basic::emit_direct(node, warnings)),
        IrProtocol::Block => Some(basic::emit_reject(node, warnings)),
        IrProtocol::Http(p) => Some(basic::emit_http(node, p, warnings)),
        IrProtocol::Socks5(p) => Some(basic::emit_socks5(node, p, warnings)),
        IrProtocol::Ssh(p) => Some(basic::emit_ssh(node, p, warnings)),
        IrProtocol::AnyTls(p) => Some(basic::emit_anytls(node, p, warnings)),
        IrProtocol::Snell(p) => basic::emit_snell(node, p, warnings),
        IrProtocol::Tailscale(p) => Some(basic::emit_tailscale(node, p, warnings)),
        IrProtocol::OpenVpn(p) => basic::emit_openvpn(node, p, warnings),
        IrProtocol::Shadowsocks(p) => shadowsocks::emit_standalone(node, p, warnings),
        IrProtocol::ShadowTls(_) => None,
        IrProtocol::Hysteria(p) => Some(tls_stream::emit_hysteria(node, p, warnings)),
        IrProtocol::Hysteria2(p) => Some(tls_stream::emit_hysteria2(node, p, warnings)),
        IrProtocol::Trojan(p) => Some(tls_stream::emit_trojan(node, p, warnings)),
        IrProtocol::Tuic(p) => Some(tls_stream::emit_tuic(node, p, warnings)),
        IrProtocol::Vmess(p) => v2ray::emit_vmess(node, p, warnings),
        IrProtocol::Vless(p) => v2ray::emit_vless(node, p, warnings),
        IrProtocol::WireGuard(p) => Some(ext::emit_wireguard(node, p, warnings)),
        IrProtocol::Mieru(p) => Some(ext::emit_mieru(node, p, warnings)),
        IrProtocol::Sudoku(p) => Some(ext::emit_sudoku(node, p, warnings)),
        IrProtocol::ShadowQuic(p) => Some(ext::emit_shadowquic(node, p, warnings)),
        IrProtocol::TrustTunnel(p) => Some(ext::emit_trusttunnel(node, p, warnings)),
        IrProtocol::Masque(p) => Some(ext::emit_masque(node, p, warnings)),
        IrProtocol::Naive(p) => ext::emit_naive(node, p, warnings),
    }
}
