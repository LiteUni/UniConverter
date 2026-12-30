//! Top-level Clash YAML/JSON parser dispatching across all 22 mihomo protocols.

mod basic;
mod ext;
mod shadowsocks;
mod tls_stream;
mod v2ray;

use serde_json::{Map, Value};

use crate::formats::{ParseOutput, TranspileError};
use crate::ir::{IrDocument, IrNode};
use crate::passes::chains;
use crate::wire::helpers::{self, FieldError};
use crate::wire::yaml;

/// Parses a Clash configuration document into canonical IR with per-entry skip warnings.
pub(super) fn parse_document(content: &str, source: &str) -> Result<ParseOutput, TranspileError> {
    let parsed = yaml::parse_document(content, source)?;
    parse_value(parsed, source)
}

/// Parses a pre-decoded Clash configuration value into canonical IR with per-entry skip warnings.
pub(super) fn parse_value(value: Value, source: &str) -> Result<ParseOutput, TranspileError> {
    let Value::Object(mut root_obj) = value else {
        return Err(TranspileError::invalid(format!(
            "{source} does not contain a configuration object"
        )));
    };

    let Some(raw_proxies) = root_obj.remove("proxies").filter(|v| !v.is_null()) else {
        return Ok(ParseOutput::default());
    };
    // Drop ignored sections (`proxy-groups`, `rules`, `dns`, etc.) before allocating IR nodes.
    drop(root_obj);

    let Value::Array(proxies) = raw_proxies else {
        return Err(FieldError::field("proxies", "expected array").into());
    };

    let mut nodes = Vec::with_capacity(proxies.len());
    let mut warnings = Vec::new();

    for (idx, item) in proxies.into_iter().enumerate() {
        let Value::Object(proxy) = item else {
            warnings.push(format!(
                "proxies[{idx}]: skipped malformed entry (expected object)"
            ));
            continue;
        };

        let label = proxy
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("<unnamed>");
        let proxy_type = match helpers::required_str(&proxy, "type", "type") {
            Ok(value) => value,
            Err(err) => {
                warnings.push(format!(
                    "proxy \"{label}\" (proxies[{idx}]): skipped ({err})"
                ));
                continue;
            }
        };

        let warning_count = warnings.len();
        match parse_proxy(&proxy, proxy_type, label, &mut warnings) {
            Ok(parsed_nodes) => {
                nodes.extend(parsed_nodes);
            }
            Err(err) => {
                warnings.truncate(warning_count);
                warnings.push(format!(
                    "proxy \"{label}\" (proxies[{idx}]): skipped ({err})"
                ));
            }
        }
    }

    chains::mark_auxiliary_shadowtls(&mut nodes);
    Ok(ParseOutput {
        document: IrDocument { nodes },
        warnings,
    })
}

fn parse_proxy(
    proxy: &Map<String, Value>,
    proxy_type: &str,
    tag: &str,
    warnings: &mut Vec<String>,
) -> Result<Vec<IrNode>, FieldError> {
    let single = match proxy_type {
        "anytls" => basic::parse_anytls(proxy, tag, warnings)?,
        "direct" => basic::parse_direct(proxy)?,
        "reject" => basic::parse_reject(proxy)?,
        "http" => basic::parse_http(proxy, tag, warnings)?,
        "socks5" => basic::parse_socks5(proxy, tag, warnings)?,
        "ssh" => basic::parse_ssh(proxy)?,
        "snell" => basic::parse_snell(proxy)?,
        "tailscale" => basic::parse_tailscale(proxy)?,
        "openvpn" => basic::parse_openvpn(proxy)?,
        "ss" => return shadowsocks::parse_shadowsocks(proxy),
        "hysteria" => tls_stream::parse_hysteria(proxy, tag, warnings)?,
        "hysteria2" => tls_stream::parse_hysteria2(proxy, tag, warnings)?,
        "trojan" => tls_stream::parse_trojan(proxy, tag, warnings)?,
        "tuic" => tls_stream::parse_tuic(proxy, tag, warnings)?,
        "vmess" => v2ray::parse_vmess(proxy, tag, warnings)?,
        "vless" => v2ray::parse_vless(proxy, tag, warnings)?,
        "wireguard" => ext::parse_wireguard(proxy)?,
        "mieru" => ext::parse_mieru(proxy)?,
        "sudoku" => ext::parse_sudoku(proxy, tag, warnings)?,
        "shadowquic" => ext::parse_shadowquic(proxy)?,
        "trusttunnel" => ext::parse_trusttunnel(proxy, tag, warnings)?,
        "masque" => ext::parse_masque(proxy)?,
        "naive" => ext::parse_naive(proxy, tag, warnings)?,
        other => {
            return Err(FieldError::new(format!("unsupported type \"{other}\"")));
        }
    };
    Ok(vec![single])
}
