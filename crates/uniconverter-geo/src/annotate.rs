use std::collections::{HashMap, HashSet};
use std::future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::task::Poll;

use uniconverter_core::{IrDocument, IrNode};

use crate::country_db::CountryLookup;
use crate::resolver::{HostResolver, SystemResolver};

/// Default number of entry hostnames resolved concurrently.
pub const DEFAULT_CONCURRENCY: usize = 12;

const SHADOWTLS_TAG_SUFFIX: &str = "-shadowtls";

/// Options controlling entry-point geolocation in [`annotate_entry_geo`].
pub struct EntryGeoOptions<'a> {
    /// Country database lookup used to map resolved IP addresses to ISO country codes.
    pub locate: &'a dyn CountryLookup,
    /// Optional DNS resolver override; defaults to [`SystemResolver`] when omitted.
    pub resolver: Option<&'a dyn HostResolver>,
    /// Maximum number of hostnames resolved concurrently. Values below `1` are clamped to `1`.
    pub concurrency: Option<usize>,
}

impl std::fmt::Debug for EntryGeoOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntryGeoOptions")
            .field("has_custom_resolver", &self.resolver.is_some())
            .field("concurrency", &self.concurrency)
            .finish_non_exhaustive()
    }
}

enum ActiveResolver<'a> {
    Provided(&'a dyn HostResolver),
    System(Box<SystemResolver>),
    Unavailable,
}

impl ActiveResolver<'_> {
    async fn resolve(&self, host: &str) -> Option<IpAddr> {
        match self {
            Self::Provided(resolver) => resolver.resolve(host).await,
            Self::System(resolver) => resolver.resolve(host).await,
            Self::Unavailable => None,
        }
    }
}

struct TagIndex<'a> {
    counts: HashMap<&'a str, usize>,
    unique: HashMap<&'a str, usize>,
    incoming_detours: HashMap<usize, usize>,
}

impl<'a> TagIndex<'a> {
    fn build(nodes: &'a [IrNode]) -> Self {
        let mut counts: HashMap<&'a str, usize> = HashMap::with_capacity(nodes.len());
        for node in nodes {
            *counts.entry(node.tag.as_str()).or_default() += 1;
        }

        let mut unique: HashMap<&'a str, usize> = HashMap::with_capacity(nodes.len());
        for (idx, node) in nodes.iter().enumerate() {
            if counts.get(node.tag.as_str()) == Some(&1) {
                unique.insert(node.tag.as_str(), idx);
            }
        }

        let mut incoming_detours: HashMap<usize, usize> = HashMap::new();
        for node in nodes {
            if let Some(detour) = node.dial.detour.as_deref()
                && let Some(&dst_idx) = unique.get(detour)
            {
                *incoming_detours.entry(dst_idx).or_default() += 1;
            }
        }

        Self {
            counts,
            unique,
            incoming_detours,
        }
    }

    fn unique_auxiliary_target(&self, nodes: &'a [IrNode], node: &IrNode) -> Option<usize> {
        let detour = node.dial.detour.as_deref()?;
        let &dst_idx = self.unique.get(detour)?;
        nodes[dst_idx].auxiliary.then_some(dst_idx)
    }

    fn entry_host(&self, nodes: &'a [IrNode], node: &'a IrNode) -> Option<&'a str> {
        let raw = self.unique_auxiliary_target(nodes, node).map_or_else(
            || node.protocol.entry_host(),
            |aux_idx| nodes[aux_idx].protocol.entry_host(),
        );
        raw.filter(|host| !host.is_empty())
    }
}

/// Appends the entry-country suffix to a node tag.
///
/// The hyphen keeps entry tags excluded from region patterns that guard against `-CC`
/// qualifiers with a lookbehind.
fn format_entry_tag(tag: &str, country_code: &str) -> String {
    format!("{tag}|IN-{country_code}")
}

fn collect_unique_hosts(nodes: &[IrNode], index: &TagIndex<'_>) -> Vec<String> {
    if nodes.is_empty() {
        return Vec::new();
    }
    // Subscriptions routinely share one entry hostname across many nodes, so resolve each once.
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for node in nodes {
        if node.auxiliary {
            continue;
        }
        if let Some(host) = index.entry_host(nodes, node)
            && seen.insert(host)
        {
            unique.push(host.to_owned());
        }
    }
    unique
}

async fn resolve_hosts(
    hosts: &[String],
    resolver: &ActiveResolver<'_>,
    locate: &dyn CountryLookup,
    concurrency: usize,
) -> (HashMap<String, String>, Vec<String>) {
    let next = AtomicUsize::new(0);
    let warnings = Mutex::new(Vec::new());
    let located = Mutex::new(HashMap::new());
    let limit = concurrency.max(1).min(hosts.len());

    let drain = async || {
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(host) = hosts.get(index) else {
                break;
            };
            let address = if let Ok(ip) = host.parse::<IpAddr>() {
                ip
            } else {
                let Some(ip) = resolver.resolve(host).await else {
                    warnings
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(format!("Could not resolve entry host \"{host}\""));
                    continue;
                };
                ip
            };

            let Some(country_code) = locate.lookup(address) else {
                warnings
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(format!("No entry country for \"{host}\" ({address})"));
                continue;
            };
            located
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(host.clone(), country_code);
        }
    };

    let mut workers: Vec<_> = (0..limit).map(|_| Box::pin(drain())).collect();
    future::poll_fn(|cx| {
        let mut index = 0;
        while index < workers.len() {
            match workers[index].as_mut().poll(cx) {
                Poll::Ready(()) => {
                    drop(workers.swap_remove(index));
                }
                Poll::Pending => {
                    index += 1;
                }
            }
        }
        if workers.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    drop(workers);

    (
        located.into_inner().unwrap_or_else(PoisonError::into_inner),
        warnings
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner),
    )
}

fn apply_entry_tags(doc: &mut IrDocument, located: &HashMap<String, String>) {
    if located.is_empty() || doc.nodes.is_empty() {
        return;
    }

    let mut planned_tags: Vec<Option<String>> = vec![None; doc.nodes.len()];
    {
        let index = TagIndex::build(&doc.nodes);
        for (idx, node) in doc.nodes.iter().enumerate() {
            if node.auxiliary {
                continue;
            }
            let Some(country_code) = index
                .entry_host(&doc.nodes, node)
                .and_then(|host| located.get(host))
            else {
                continue;
            };
            let new_tag = format_entry_tag(&node.tag, country_code);

            // Rename paired `<old_tag>-shadowtls` auxiliary shells only when both tags and the
            // detour edge are unambiguous so duplicate tags cannot rewire another node's chain.
            if index.counts.get(node.tag.as_str()) == Some(&1)
                && let Some(aux_idx) = index.unique_auxiliary_target(&doc.nodes, node)
                && index.incoming_detours.get(&aux_idx) == Some(&1)
            {
                let aux_tag = doc.nodes[aux_idx].tag.as_str();
                if aux_tag
                    .strip_suffix(SHADOWTLS_TAG_SUFFIX)
                    .is_some_and(|prefix| prefix == node.tag.as_str())
                {
                    let new_aux_tag = format!("{new_tag}{SHADOWTLS_TAG_SUFFIX}");
                    if !index.counts.contains_key(new_aux_tag.as_str()) {
                        planned_tags[aux_idx] = Some(new_aux_tag);
                    }
                }
            }

            planned_tags[idx] = Some(new_tag);
        }
    }

    // Rewrite `dial.detour` only when every node sharing `old_tag` ends up at the same `new_tag`.
    let detour_updates: Vec<(usize, String)> = {
        let mut renamed_tags: HashMap<&str, Option<&str>> = HashMap::with_capacity(doc.nodes.len());
        for (node, planned) in doc.nodes.iter().zip(&planned_tags) {
            let final_tag = planned.as_deref().unwrap_or(node.tag.as_str());
            renamed_tags
                .entry(node.tag.as_str())
                .and_modify(|slot| {
                    if *slot != Some(final_tag) {
                        *slot = None;
                    }
                })
                .or_insert(Some(final_tag));
        }

        doc.nodes
            .iter()
            .enumerate()
            .filter_map(|(idx, node)| {
                let detour = node.dial.detour.as_deref()?;
                let new_tag = (*renamed_tags.get(detour)?)?;
                (new_tag != detour).then(|| (idx, new_tag.to_owned()))
            })
            .collect()
    };

    for (node, planned) in doc.nodes.iter_mut().zip(planned_tags) {
        if let Some(new_tag) = planned {
            node.tag = new_tag;
        }
    }

    for (idx, new_tag) in detour_updates {
        doc.nodes[idx].dial.detour = Some(new_tag);
    }
}

/// Annotates each non-auxiliary node's `tag` in place with `|IN-{CC}` for its entry address.
///
/// For nodes whose `dial.detour` targets an unambiguous `auxiliary` node (such as an expanded
/// ShadowTLS shell), the auxiliary node's entry host is resolved instead, and an accompanying
/// `<old_tag>-shadowtls` auxiliary node is renamed alongside its owning node when unambiguous.
/// All `dial.detour` references pointing to unambiguously renamed tags are rewritten to match.
///
/// Returns non-fatal warnings for hosts that could not be resolved or mapped to a country;
/// affected nodes keep their original tags.
pub async fn annotate_entry_geo(
    doc: &mut IrDocument,
    options: &EntryGeoOptions<'_>,
) -> Vec<String> {
    let hosts = {
        let index = TagIndex::build(&doc.nodes);
        collect_unique_hosts(&doc.nodes, &index)
    };
    if hosts.is_empty() {
        return Vec::new();
    }

    let needs_dns = hosts.iter().any(|host| host.parse::<IpAddr>().is_err());
    let resolver = match (options.resolver, needs_dns) {
        (Some(custom), _) => ActiveResolver::Provided(custom),
        (None, true) => SystemResolver::new().map_or(ActiveResolver::Unavailable, |resolver| {
            ActiveResolver::System(Box::new(resolver))
        }),
        (None, false) => ActiveResolver::Unavailable,
    };

    let concurrency = options.concurrency.unwrap_or(DEFAULT_CONCURRENCY);
    let (located, warnings) = resolve_hosts(&hosts, &resolver, options.locate, concurrency).await;
    apply_entry_tags(doc, &located);
    warnings
}
