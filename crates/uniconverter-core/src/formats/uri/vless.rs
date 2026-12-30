//! VLESS share URI (`vless://`) parser and emitter.

use crate::formats::uri::common::{self, ParsedUri, QueryBuilder};
use crate::formats::uri::tls_transport;
use crate::ir::{IrNode, IrProtocol, ShadowTlsProxy, VlessProxy};

pub(crate) fn parse(raw: &str) -> Result<Vec<IrNode>, &'static str> {
    let parsed = ParsedUri::parse(raw, false)?;
    let raw_uuid = parsed.raw_userinfo.as_deref().ok_or("missing VLESS uuid")?;
    let uuid = common::percent_decode(raw_uuid)?;
    if uuid.is_empty() {
        return Err("missing VLESS uuid");
    }

    let flow = parsed.query.get("flow").map(str::to_owned);
    let encryption = parsed
        .query
        .get("encryption")
        .filter(|val| *val != "none")
        .map(str::to_owned);
    let packet_encoding = parsed
        .query
        .get_any(&["packetEncoding", "packet_encoding"])
        .map(str::to_owned);
    let tls = tls_transport::parse_tls_query(&parsed.query, false)?;
    let transport = tls_transport::parse_transport_query(&parsed.query)?;
    let shadowtls = common::parse_inline_shadowtls_query(&parsed.query)?;

    let tag = parsed.tag_or_default("vless");
    let mut node = IrNode::new(
        tag.clone(),
        IrProtocol::Vless(Box::new(VlessProxy {
            server: parsed.host.clone(),
            port: parsed.port,
            uuid,
            flow,
            encryption,
            packet_encoding,
            client_version: None,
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
    proxy: &VlessProxy,
    shadowtls: Option<(&IrNode, &ShadowTlsProxy)>,
    warnings: &mut Vec<String>,
) -> Result<String, &'static str> {
    if let Some((stls_node, stls)) = shadowtls {
        common::validate_shadowtls_for_emit(stls_node, stls)?;
    }

    let mut query = QueryBuilder::default();
    query.push("encryption", proxy.encryption.as_deref().unwrap_or("none"));
    query.push_opt("flow", proxy.flow.as_deref());
    query.push_opt("packetEncoding", proxy.packet_encoding.as_deref());
    tls_transport::emit_tls_query(proxy.tls.as_ref(), true, &node.tag, &mut query, warnings);
    tls_transport::emit_transport_query(
        proxy.transport.as_ref(),
        true,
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

    let userinfo = common::encode_userinfo(&proxy.uuid);
    Ok(common::format_uri(
        "vless",
        Some(&userinfo),
        &proxy.server,
        proxy.port,
        &query,
        &node.tag,
    ))
}
