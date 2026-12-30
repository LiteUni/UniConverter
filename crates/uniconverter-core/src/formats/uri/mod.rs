//! Proxy share URI list codec (plain text and Base64 subscriptions).

mod common;
mod quic_tls;
mod shadowsocks;
mod tls_transport;
mod trojan;
mod tunnel;
mod vless;
mod vmess;

use std::collections::{HashMap, HashSet};

use crate::formats::{EmitOptions, EmitOutput, ParseOutput, TranspileError};
use crate::ir::{IrDocument, IrNode, IrProtocol, NaiveNetwork, ShadowTlsProxy};
use crate::passes::chains::{self, ChainItem, ChainView};
use crate::wire::base64_text::{self, MAX_BASE64_OUTPUT_BYTES};

/// Parses plain or Base64-encoded proxy share URIs into canonical IR.
///
/// # Errors
///
/// Returns [`TranspileError`] when a non-URI payload fails bounded Base64 decoding or is JSON.
pub(crate) fn parse(content: &str, source: &str) -> Result<ParseOutput, TranspileError> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Ok(ParseOutput::default());
    }

    let decoded_payload;
    let text = if is_json_like(trimmed) {
        return Err(TranspileError::invalid(
            "JSON input is not a share URI list",
        ));
    } else if has_uri_line(trimmed) || is_comments_only(trimmed) {
        trimmed
    } else {
        decoded_payload = base64_text::decode_utf8(trimmed, MAX_BASE64_OUTPUT_BYTES)?;
        decoded_payload.as_str()
    };

    Ok(parse_lines(text, source))
}

/// Parses already-decoded plain-text URI lines into canonical IR.
pub(crate) fn parse_lines(text: &str, source: &str) -> ParseOutput {
    let mut nodes: Vec<IrNode> = Vec::new();
    let mut warnings = Vec::new();
    let mut used_tags = HashSet::new();
    let mut next_suffix = HashMap::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = idx + 1;
        let scheme = extract_safe_scheme(line);
        match parse_single_uri(line, scheme) {
            Ok(parsed_nodes) => {
                for mut node in parsed_nodes {
                    if node.auxiliary {
                        let new_aux_tag =
                            make_unique_tag(node.tag, &mut used_tags, &mut next_suffix);
                        if let Some(prev) = nodes.last_mut()
                            && prev.dial.detour.is_some()
                        {
                            prev.dial.detour = Some(new_aux_tag.clone());
                        }
                        node.tag = new_aux_tag;
                    } else {
                        node.tag = make_unique_tag(node.tag, &mut used_tags, &mut next_suffix);
                    }
                    nodes.push(node);
                }
            }
            Err(reason) => {
                let prefix = if source.is_empty() {
                    format!("line {line_no} ({scheme})")
                } else {
                    format!("{source}: line {line_no} ({scheme})")
                };
                warnings.push(format!("{prefix}: {reason}"));
            }
        }
    }

    ParseOutput {
        document: IrDocument { nodes },
        warnings,
    }
}

/// Emits canonical IR as line-delimited share URIs (optionally Base64-encoded).
///
/// # Errors
///
/// Returns [`TranspileError`] when serialization fails.
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches shared dialect emit dispatch signature in formats/mod.rs"
)]
pub(crate) fn emit(doc: &IrDocument, options: &EmitOptions) -> Result<EmitOutput, TranspileError> {
    let view = chains::fold_inline_shadowtls(doc);
    let (extra_pairs, absorbed_stls) = find_inline_vless_trojan_shadowtls_pairs(&view);

    let mut payload = String::new();
    let mut warnings = Vec::new();

    for item in &view.items {
        match item {
            ChainItem::InlineShadowTls(pair) => {
                let (IrProtocol::Shadowsocks(ss), IrProtocol::ShadowTls(stls)) =
                    (&pair.shadowsocks.protocol, &pair.shadowtls.protocol)
                else {
                    continue;
                };
                match shadowsocks::emit(
                    pair.shadowsocks,
                    ss,
                    Some((pair.shadowtls, stls)),
                    &mut warnings,
                ) {
                    Ok(line) => push_line(&mut payload, &line),
                    Err(reason) => warnings.push(format!(
                        "node \"{}\": skipped shadowsocks+shadowtls pair ({reason})",
                        pair.shadowsocks.tag
                    )),
                }
            }
            ChainItem::Standalone(node) => {
                if absorbed_stls.contains(&node_addr(node)) {
                    continue;
                }
                if matches!(node.protocol, IrProtocol::ShadowTls(_)) {
                    warnings.push(format!(
                        "node \"{}\": skipped unfolded shadowtls node (not uniquely paired with a matching proxy node)",
                        node.tag
                    ));
                    continue;
                }
                let paired_stls = extra_pairs.get(&node_addr(node)).copied();
                if paired_stls.is_none()
                    && let Some(detour) = node.dial.detour.as_deref()
                {
                    warnings.push(format!(
                        "node \"{}\": skipped {} node with unsupported detour \"{detour}\"",
                        node.tag,
                        node.protocol.protocol_name()
                    ));
                    continue;
                }
                emit_standalone_node(node, paired_stls, &mut payload, &mut warnings);
            }
        }
    }

    let content = if payload.is_empty() {
        payload
    } else if options.uri_base64 {
        base64_text::encode_standard(payload.as_bytes())
    } else {
        payload
    };

    Ok(EmitOutput { content, warnings })
}

fn push_line(payload: &mut String, line: &str) {
    payload.push_str(line);
    payload.push('\n');
}

fn emit_standalone_node(
    node: &IrNode,
    paired_stls: Option<(&IrNode, &ShadowTlsProxy)>,
    payload: &mut String,
    warnings: &mut Vec<String>,
) {
    match &node.protocol {
        IrProtocol::Vless(proxy) => match vless::emit(node, proxy, paired_stls, warnings) {
            Ok(line) => push_line(payload, &line),
            Err(reason) => warnings.push(format!(
                "node \"{}\": skipped vless node ({reason})",
                node.tag
            )),
        },
        IrProtocol::Vmess(proxy) => push_line(payload, &vmess::emit(node, proxy, warnings)),
        IrProtocol::Shadowsocks(proxy) => match shadowsocks::emit(node, proxy, None, warnings) {
            Ok(line) => push_line(payload, &line),
            Err(reason) => warnings.push(format!(
                "node \"{}\": skipped shadowsocks node ({reason})",
                node.tag
            )),
        },
        IrProtocol::Trojan(proxy) => match trojan::emit(node, proxy, paired_stls, warnings) {
            Ok(line) => push_line(payload, &line),
            Err(reason) => warnings.push(format!(
                "node \"{}\": skipped trojan node ({reason})",
                node.tag
            )),
        },
        IrProtocol::Hysteria2(proxy) => {
            push_line(payload, &quic_tls::emit_hysteria2(node, proxy, warnings));
        }
        IrProtocol::Hysteria(proxy) => {
            push_line(payload, &quic_tls::emit_hysteria(node, proxy, warnings));
        }
        IrProtocol::Tuic(proxy) => push_line(payload, &quic_tls::emit_tuic(node, proxy, warnings)),
        IrProtocol::AnyTls(proxy) => {
            push_line(payload, &quic_tls::emit_anytls(node, proxy, warnings));
        }
        IrProtocol::WireGuard(proxy) => match tunnel::emit_wireguard(node, proxy) {
            Ok(line) => push_line(payload, &line),
            Err(reason) => warnings.push(format!(
                "node \"{}\": skipped wireguard node ({reason})",
                node.tag
            )),
        },
        IrProtocol::Socks5(proxy) => {
            push_line(payload, &tunnel::emit_socks5(node, proxy, warnings));
        }
        IrProtocol::Http(proxy) => push_line(payload, &tunnel::emit_http(node, proxy, warnings)),
        IrProtocol::Snell(proxy) => push_line(payload, &tunnel::emit_snell(node, proxy)),
        IrProtocol::Naive(proxy) => match tunnel::emit_naive(node, proxy, warnings) {
            Ok(line) => push_line(payload, &line),
            Err(reason) => warnings.push(format!(
                "node \"{}\": skipped naive node ({reason})",
                node.tag
            )),
        },
        other => warnings.push(format!(
            "node \"{}\": skipped unsupported protocol \"{}\" in URI output",
            node.tag,
            other.protocol_name()
        )),
    }
}

fn parse_single_uri(line: &str, scheme: &str) -> Result<Vec<IrNode>, &'static str> {
    if !line.contains("://") {
        return Err("missing scheme separator");
    }
    match scheme {
        "vless" => vless::parse(line),
        "vmess" => vmess::parse(line),
        "ss" => shadowsocks::parse(line),
        "trojan" => trojan::parse(line),
        "hysteria2" | "hy2" => quic_tls::parse_hysteria2(line),
        "hysteria" => quic_tls::parse_hysteria(line),
        "tuic" => quic_tls::parse_tuic(line),
        "anytls" => quic_tls::parse_anytls(line),
        "wireguard" | "wg" => tunnel::parse_wireguard(line),
        "socks5" | "socks" => tunnel::parse_socks5(line),
        "http" => tunnel::parse_http(line, false),
        "https" => tunnel::parse_http(line, true),
        "snell" => tunnel::parse_snell(line),
        "naive+https" | "naive" => tunnel::parse_naive(line, NaiveNetwork::Https),
        "naive+quic" => tunnel::parse_naive(line, NaiveNetwork::Quic),
        _ => Err("unsupported scheme"),
    }
}

fn is_json_like(trimmed: &str) -> bool {
    trimmed.starts_with('{') || trimmed.starts_with('[')
}

fn is_comments_only(trimmed: &str) -> bool {
    trimmed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .all(|line| line.starts_with('#'))
}

fn has_uri_line(trimmed: &str) -> bool {
    trimmed.lines().map(str::trim).any(|line| {
        if line.is_empty() || line.starts_with('#') {
            return false;
        }
        let Some((scheme, _)) = line.split_once("://") else {
            return false;
        };
        is_valid_scheme(scheme)
    })
}

fn is_valid_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn extract_safe_scheme(line: &str) -> &str {
    // Only return static scheme tokens so secrets inside malformed lines can never leak.
    let Some((scheme, _)) = line.split_once("://") else {
        return "unknown";
    };
    if !is_valid_scheme(scheme) || scheme.len() > 24 {
        return "unknown";
    }
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => "vless",
        "vmess" => "vmess",
        "ss" => "ss",
        "trojan" => "trojan",
        "hysteria2" => "hysteria2",
        "hy2" => "hy2",
        "hysteria" => "hysteria",
        "tuic" => "tuic",
        "anytls" => "anytls",
        "wireguard" => "wireguard",
        "wg" => "wg",
        "socks5" => "socks5",
        "socks" => "socks",
        "http" => "http",
        "https" => "https",
        "snell" => "snell",
        "naive+https" => "naive+https",
        "naive+quic" => "naive+quic",
        "naive" => "naive",
        "direct" => "direct",
        "block" => "block",
        "ssh" => "ssh",
        "shadowtls" => "shadowtls",
        "tailscale" => "tailscale",
        "openvpn" => "openvpn",
        "mieru" => "mieru",
        "sudoku" => "sudoku",
        "shadowquic" => "shadowquic",
        "trusttunnel" => "trusttunnel",
        "masque" => "masque",
        _ => "unsupported",
    }
}

fn make_unique_tag(
    base: String,
    used: &mut HashSet<String>,
    next_suffix: &mut HashMap<String, u32>,
) -> String {
    if used.insert(base.clone()) {
        return base;
    }
    let counter = next_suffix.entry(base.clone()).or_insert(2);
    loop {
        let candidate = format!("{base}-{counter}");
        *counter += 1;
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
}

fn node_addr(node: &IrNode) -> usize {
    std::ptr::from_ref(node).addr()
}

fn find_inline_vless_trojan_shadowtls_pairs<'a>(
    view: &ChainView<'a>,
) -> (
    HashMap<usize, (&'a IrNode, &'a ShadowTlsProxy)>,
    HashSet<usize>,
) {
    let mut tag_to_node: HashMap<&'a str, Option<&'a IrNode>> = HashMap::new();
    let mut incoming: HashMap<usize, Vec<&'a IrNode>> = HashMap::new();

    for item in &view.items {
        if let ChainItem::Standalone(node) = item {
            // Mark duplicated tags ambiguous so detour targets never bind to the wrong node.
            tag_to_node
                .entry(node.tag.as_str())
                .and_modify(|slot| *slot = None)
                .or_insert(Some(*node));
        }
    }
    for item in &view.items {
        if let ChainItem::Standalone(node) = item
            && let Some(detour) = node.dial.detour.as_deref()
            && let Some(Some(target)) = tag_to_node.get(detour)
        {
            incoming.entry(node_addr(target)).or_default().push(*node);
        }
    }

    let mut pairs = HashMap::new();
    let mut absorbed = HashSet::new();
    for stls_node in &view.unfolded_shadowtls {
        let IrProtocol::ShadowTls(stls) = &stls_node.protocol else {
            continue;
        };
        let stls_key = node_addr(stls_node);
        let Some(refs) = incoming.get(&stls_key) else {
            continue;
        };
        if refs.len() != 1 {
            continue;
        }
        let inner = refs[0];
        let matches_endpoint = match &inner.protocol {
            IrProtocol::Vless(vless) => vless.server == stls.server && vless.port == stls.port,
            IrProtocol::Trojan(trojan) => trojan.server == stls.server && trojan.port == stls.port,
            _ => false,
        };
        if matches_endpoint {
            pairs.insert(node_addr(inner), (*stls_node, stls));
            absorbed.insert(stls_key);
        }
    }

    (pairs, absorbed)
}
