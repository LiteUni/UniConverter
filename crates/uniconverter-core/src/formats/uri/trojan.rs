//! Trojan share URI (`trojan://`) parser and emitter.

use crate::formats::uri::common::{self, ParsedUri, QueryBuilder};
use crate::formats::uri::tls_transport;
use crate::ir::{IrNode, IrProtocol, ShadowTlsProxy, TrojanProxy};

pub(crate) fn parse(raw: &str) -> Result<Vec<IrNode>, &'static str> {
    let parsed = ParsedUri::parse(raw, false)?;
    let raw_password = parsed
        .raw_userinfo
        .as_deref()
        .ok_or("missing Trojan password")?;
    let password = common::percent_decode(raw_password)?;
    if password.is_empty() {
        return Err("missing Trojan password");
    }

    let tls = tls_transport::parse_tls_query(&parsed.query, true)?;
    let transport = tls_transport::parse_transport_query(&parsed.query)?;
    let shadowtls = common::parse_inline_shadowtls_query(&parsed.query)?;

    let tag = parsed.tag_or_default("trojan");
    let mut node = IrNode::new(
        tag.clone(),
        IrProtocol::Trojan(Box::new(TrojanProxy {
            server: parsed.host.clone(),
            port: parsed.port,
            password,
            transport,
            tls,
            multiplex: None,
        })),
    );

    if let Some(spec) = shadowtls {
        let stls_node = common::build_shadowtls_node(&tag, &parsed.host, parsed.port, spec);
        node.dial.detour = Some(stls_node.tag.clone());
        Ok(vec![node, stls_node])
    } else {
        Ok(vec![node])
    }
}

pub(crate) fn emit(
    node: &IrNode,
    proxy: &TrojanProxy,
    shadowtls: Option<(&IrNode, &ShadowTlsProxy)>,
    warnings: &mut Vec<String>,
) -> Result<String, &'static str> {
    if let Some((stls_node, stls)) = shadowtls {
        common::validate_shadowtls_for_emit(stls_node, stls)?;
    }

    let mut query = QueryBuilder::default();
    tls_transport::emit_tls_query(proxy.tls.as_ref(), true, &node.tag, &mut query, warnings);
    tls_transport::emit_transport_query(
        proxy.transport.as_ref(),
        false,
        &node.tag,
        &mut query,
        warnings,
    );
    if let Some((_, stls)) = shadowtls {
        common::emit_inline_shadowtls_query(stls, &mut query);
    }
    if proxy.multiplex.is_some() {
        warnings.push(format!(
            "node \"{}\": omitted multiplex settings not representable in URI",
            node.tag
        ));
    }

    let userinfo = common::encode_userinfo(&proxy.password);
    Ok(common::format_uri(
        "trojan",
        Some(&userinfo),
        &proxy.server,
        proxy.port,
        &query,
        &node.tag,
    ))
}
