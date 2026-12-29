use std::collections::{HashMap, HashSet};
use std::future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::task::Poll;

use clash2sing_box_core::common;
use serde_json::{Map, Value};

use crate::country_db::CountryLookup;
use crate::resolver::{HostResolver, SystemResolver};

/// Default number of entry hostnames resolved concurrently.
pub const DEFAULT_CONCURRENCY: usize = 12;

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

/// Returns the `server` of a proxy matching `ClashProxyRaw` identity (`name`, `type`, `server`).
fn entry_host(map: &Map<String, Value>) -> Option<&str> {
    let _name = common::required_str(map, "name", "name").ok()?;
    let _kind = common::required_str(map, "type", "type").ok()?;
    // A proxy without a `server` is one `convert` will skip anyway.
    common::required_str(map, "server", "server").ok()
}

/// Appends the entry-country suffix to a proxy name.
///
/// The hyphen is load-bearing. Region groups use `(?<!-)\bJP\b` so they skip exit-side region
/// qualifiers (`TK-US`, `GM-US`, `-US⁰`); an entry tag formatted the same way is excluded by
/// that same lookbehind, keeping nodes whose entry and exit differ out of the entry region group.
fn append_entry_tag(name: &mut String, country_code: &str) {
    name.push_str("|IN-");
    name.push_str(country_code);
}

fn collect_unique_hosts(clash: &Value) -> Vec<String> {
    let Some(proxies) = clash.get("proxies").and_then(Value::as_array) else {
        return Vec::new();
    };
    if proxies.is_empty() {
        return Vec::new();
    }
    // Airports routinely put every node behind one entry hostname, so resolve each host once.
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for proxy in proxies {
        if let Some(map) = proxy.as_object()
            && let Some(host) = entry_host(map)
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

fn apply_entry_tags(clash: &mut Value, located: &HashMap<String, String>) {
    if located.is_empty() {
        return;
    }
    let Some(proxies) = clash.get_mut("proxies").and_then(Value::as_array_mut) else {
        return;
    };
    let mut renamed: HashMap<String, Option<String>> = HashMap::new();
    for proxy in &mut *proxies {
        let Some(map) = proxy.as_object_mut() else {
            continue;
        };
        let Some(country_code) = entry_host(map).and_then(|host| located.get(host)) else {
            continue;
        };
        if let Some(Value::String(name)) = map.get_mut("name") {
            let old_name = name.clone();
            append_entry_tag(name, country_code);
            let new_name = name.clone();
            renamed
                .entry(old_name)
                .and_modify(|slot| {
                    if slot.as_deref() != Some(new_name.as_str()) {
                        *slot = None;
                    }
                })
                .or_insert(Some(new_name));
        }
    }

    if renamed.is_empty() {
        return;
    }
    // Keep `dialer-proxy` chains aligned with annotated proxy tags.
    for proxy in proxies {
        let Some(map) = proxy.as_object_mut() else {
            continue;
        };
        if let Some(Value::String(dialer)) = map.get_mut("dialer-proxy")
            && let Some(Some(new_name)) = renamed.get(dialer.as_str())
        {
            *dialer = new_name.clone();
        }
    }
}

/// Annotates each Clash proxy's `name` in place with `|IN-{CC}` for its entry address.
///
/// Mutates `clash["proxies"][i]["name"]` in place and returns warnings for hosts that could not
/// be resolved or mapped to a country. Missing countries are non-fatal: affected nodes keep
/// their original names. Documents without a non-empty `proxies` array are left untouched.
pub async fn annotate_entry_geo(clash: &mut Value, options: &EntryGeoOptions<'_>) -> Vec<String> {
    let hosts = collect_unique_hosts(clash);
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
    apply_entry_tags(clash, &located);
    warnings
}
