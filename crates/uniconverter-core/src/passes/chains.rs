//! Canonical ShadowTLS chain detection, auxiliary marking, and inline folding.

use std::collections::{HashMap, HashSet};

use crate::ir::{IrDocument, IrNode, IrProtocol};

/// A Shadowsocks node paired with the unique ShadowTLS shell node it detours through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoldedShadowTls<'a> {
    /// Inner Shadowsocks node.
    pub shadowsocks: &'a IrNode,
    /// Outer ShadowTLS shell node.
    pub shadowtls: &'a IrNode,
}

/// Element produced by [`fold_inline_shadowtls`] preserving document order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainItem<'a> {
    /// Node emitted on its own.
    Standalone(&'a IrNode),
    /// Shadowsocks + ShadowTLS pair foldable into an inline representation (Clash/URI).
    InlineShadowTls(FoldedShadowTls<'a>),
}

/// Projected view separating foldable inline ShadowTLS chains from standalone nodes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainView<'a> {
    /// Ordered entries with folded ShadowTLS shell nodes absorbed into their Shadowsocks pair.
    pub items: Vec<ChainItem<'a>>,
    /// ShadowTLS nodes that could not be folded (unreferenced, shared, or mismatched endpoints).
    pub unfolded_shadowtls: Vec<&'a IrNode>,
}

fn find_foldable_shadowtls_pairs(nodes: &[IrNode]) -> HashMap<usize, usize> {
    let mut tag_to_index: HashMap<&str, Option<usize>> = HashMap::with_capacity(nodes.len());
    for (idx, node) in nodes.iter().enumerate() {
        // Mark duplicate tags ambiguous so detours never bind to the wrong node after merges.
        tag_to_index
            .entry(node.tag.as_str())
            .and_modify(|slot| *slot = None)
            .or_insert(Some(idx));
    }

    let mut incoming: HashMap<usize, Vec<usize>> = HashMap::new();
    for (src_idx, node) in nodes.iter().enumerate() {
        if let Some(detour) = node.dial.detour.as_deref()
            && let Some(Some(dst_idx)) = tag_to_index.get(detour)
        {
            incoming.entry(*dst_idx).or_default().push(src_idx);
        }
    }

    let mut pairs = HashMap::new();
    for (stls_idx, stls_node) in nodes.iter().enumerate() {
        let IrProtocol::ShadowTls(stls) = &stls_node.protocol else {
            continue;
        };
        let Some(refs) = incoming.get(&stls_idx) else {
            continue;
        };
        if refs.len() != 1 {
            continue;
        }
        let ss_idx = refs[0];
        if ss_idx == stls_idx {
            continue;
        }
        let IrProtocol::Shadowsocks(ss) = &nodes[ss_idx].protocol else {
            continue;
        };
        let endpoints_match = (ss.server.is_none() && ss.port.is_none())
            || (ss.server.as_deref() == Some(stls.server.as_str()) && ss.port == Some(stls.port));
        if endpoints_match {
            pairs.insert(ss_idx, stls_idx);
        }
    }

    pairs
}

/// Marks `ShadowTls` nodes `auxiliary = true` when uniquely chained under one matching Shadowsocks node.
///
/// Resets `auxiliary = false` on any `ShadowTls` node that is unreferenced, referenced by multiple
/// nodes, referenced by a non-Shadowsocks node, or paired with mismatched `server`/`port`.
pub fn mark_auxiliary_shadowtls(nodes: &mut [IrNode]) {
    let aux_indices: HashSet<usize> = find_foldable_shadowtls_pairs(nodes).into_values().collect();
    for (idx, node) in nodes.iter_mut().enumerate() {
        if matches!(node.protocol, IrProtocol::ShadowTls(_)) {
            node.auxiliary = aux_indices.contains(&idx);
        }
    }
}

/// Projects `doc` into standalone nodes and inline Shadowsocks+ShadowTLS pairs for Clash and URI emitters.
#[must_use]
pub fn fold_inline_shadowtls(doc: &IrDocument) -> ChainView<'_> {
    let pairs = find_foldable_shadowtls_pairs(&doc.nodes);
    let absorbed_stls: HashSet<usize> = pairs.values().copied().collect();

    let mut view = ChainView::default();
    for (idx, node) in doc.nodes.iter().enumerate() {
        if absorbed_stls.contains(&idx) {
            continue;
        }
        if let Some(&stls_idx) = pairs.get(&idx) {
            view.items.push(ChainItem::InlineShadowTls(FoldedShadowTls {
                shadowsocks: node,
                shadowtls: &doc.nodes[stls_idx],
            }));
            continue;
        }
        if matches!(node.protocol, IrProtocol::ShadowTls(_)) {
            view.unfolded_shadowtls.push(node);
        }
        view.items.push(ChainItem::Standalone(node));
    }
    view
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{ShadowTlsProxy, ShadowsocksProxy, TlsOptions};

    fn make_ss(tag: &str, server: Option<&str>, port: Option<u16>, detour: Option<&str>) -> IrNode {
        let mut node = IrNode::new(
            tag,
            IrProtocol::Shadowsocks(ShadowsocksProxy {
                server: server.map(str::to_owned),
                port,
                cipher: "2022-blake3-aes-128-gcm".to_owned(),
                password: "pw".to_owned(),
                plugin: None,
                udp_over_tcp: None,
                multiplex: None,
            }),
        );
        node.dial.detour = detour.map(str::to_owned);
        node
    }

    fn make_stls(tag: &str, server: &str, port: u16) -> IrNode {
        IrNode::new(
            tag,
            IrProtocol::ShadowTls(ShadowTlsProxy {
                server: server.to_owned(),
                port,
                version: 3,
                password: Some("spw".to_owned()),
                tls: TlsOptions {
                    enabled: true,
                    server_name: Some("sni.example".to_owned()),
                    ..TlsOptions::default()
                },
            }),
        )
    }

    #[test]
    fn folds_single_matching_shadowtls_pair_and_marks_auxiliary() {
        let mut doc = IrDocument {
            nodes: vec![
                make_ss("ss-none", None, None, Some("stls-1")),
                make_stls("stls-1", "a.example", 443),
                make_ss("ss-same", Some("b.example"), Some(443), Some("stls-2")),
                make_stls("stls-2", "b.example", 443),
            ],
        };

        mark_auxiliary_shadowtls(&mut doc.nodes);
        assert!(!doc.nodes[0].auxiliary);
        assert!(doc.nodes[1].auxiliary);
        assert!(!doc.nodes[2].auxiliary);
        assert!(doc.nodes[3].auxiliary);

        let view = fold_inline_shadowtls(&doc);
        assert_eq!(view.unfolded_shadowtls, Vec::<&IrNode>::new());
        assert_eq!(view.items.len(), 2);
        assert!(matches!(
            view.items[0],
            ChainItem::InlineShadowTls(pair)
                if pair.shadowsocks.tag == "ss-none" && pair.shadowtls.tag == "stls-1"
        ));
        assert!(matches!(
            view.items[1],
            ChainItem::InlineShadowTls(pair)
                if pair.shadowsocks.tag == "ss-same" && pair.shadowtls.tag == "stls-2"
        ));
    }

    #[test]
    fn does_not_fold_shared_unreferenced_or_mismatched_shadowtls() {
        let mut doc = IrDocument {
            nodes: vec![
                make_stls("stls-shared", "a.example", 443),
                make_ss("ss-1", None, None, Some("stls-shared")),
                make_ss("ss-2", None, None, Some("stls-shared")),
                make_stls("stls-mismatch", "b.example", 443),
                make_ss(
                    "ss-mismatch",
                    Some("c.example"),
                    Some(443),
                    Some("stls-mismatch"),
                ),
                make_stls("stls-orphan", "d.example", 443),
            ],
        };
        doc.nodes[5].auxiliary = true;

        mark_auxiliary_shadowtls(&mut doc.nodes);
        assert!(!doc.nodes[0].auxiliary);
        assert!(!doc.nodes[3].auxiliary);
        assert!(!doc.nodes[5].auxiliary);

        let view = fold_inline_shadowtls(&doc);
        assert_eq!(view.items.len(), 6);
        assert_eq!(view.unfolded_shadowtls.len(), 3);
    }
}
