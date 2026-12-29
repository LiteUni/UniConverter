//! Selector and URLTest proxy group construction.

use std::collections::HashSet;

use serde_json::{Map, Value};

use super::ConvertError;
use crate::options::{GroupSpec, OutboundOptions};

pub(super) struct GroupOutbounds {
    pub(super) outbounds: Vec<Value>,
    pub(super) warnings: Vec<String>,
}

fn string_array(items: impl IntoIterator<Item = String>) -> Value {
    Value::Array(items.into_iter().map(Value::String).collect())
}

fn selector_outbound(tag: &str, outbounds: Vec<String>, default_tag: &str) -> Value {
    let mut map = Map::new();
    map.insert("type".to_owned(), Value::String("selector".to_owned()));
    map.insert("tag".to_owned(), Value::String(tag.to_owned()));
    map.insert("outbounds".to_owned(), string_array(outbounds));
    map.insert("default".to_owned(), Value::String(default_tag.to_owned()));
    Value::Object(map)
}

fn urltest_outbound(tag: &str, outbounds: Vec<String>) -> Value {
    let mut map = Map::new();
    map.insert("type".to_owned(), Value::String("urltest".to_owned()));
    map.insert("tag".to_owned(), Value::String(tag.to_owned()));
    map.insert("outbounds".to_owned(), string_array(outbounds));
    Value::Object(map)
}

fn resolve_selector_default(
    selectable_tags: &[String],
    index: isize,
) -> Result<&str, ConvertError> {
    let len = selectable_tags.len();
    let target = if index >= 0 {
        usize::try_from(index)
            .ok()
            .and_then(|pos| selectable_tags.get(pos))
    } else {
        len.checked_add_signed(index)
            .and_then(|pos| selectable_tags.get(pos))
    };
    target
        .map(String::as_str)
        .ok_or(ConvertError::InvalidSelectorDefault { index, len })
}

/// Builds primary selectors, `urltest-proxy`, and named `tag` / `urltest-<tag>` groups.
pub(super) fn build_group_outbounds(
    selectable_tags: &[String],
    testable_tags: &[String],
    outbound_options: Option<&OutboundOptions>,
) -> Result<GroupOutbounds, ConvertError> {
    let mut warnings = Vec::new();
    let excluded: HashSet<&str> = outbound_options
        .map_or_default(|opts| opts.no_urltest.iter().map(String::as_str).collect());

    let selectable_set: HashSet<&str> = selectable_tags.iter().map(String::as_str).collect();
    if let Some(opts) = outbound_options {
        let mut seen = HashSet::new();
        for tag in &opts.no_urltest {
            if seen.insert(tag.as_str()) && !selectable_set.contains(tag.as_str()) {
                warnings.push(format!(
                    "No outbound named \"{tag}\" to exclude from URLTest"
                ));
            }
        }
    }

    let raceable_tags: Vec<String> = testable_tags
        .iter()
        .filter(|tag| !excluded.contains(tag.as_str()))
        .cloned()
        .collect();

    let urltest_tag = "urltest-proxy";
    // Falling back keeps a direct-only config from producing an empty URLTest group,
    // without silently restoring explicitly excluded tags.
    let urltest_members = if raceable_tags.is_empty() {
        let non_excluded: Vec<String> = selectable_tags
            .iter()
            .filter(|tag| !excluded.contains(tag.as_str()))
            .cloned()
            .collect();
        if !selectable_tags.is_empty() && non_excluded.is_empty() {
            return Err(ConvertError::NoUrltestMembers);
        }
        non_excluded
    } else {
        raceable_tags.clone()
    };
    let urltest = urltest_outbound(urltest_tag, urltest_members);

    let default_selector_tags = ["proxy".to_owned()];
    let selector_tags: &[String] = outbound_options
        .and_then(|opts| opts.selector.as_ref())
        .and_then(|sel| sel.tag.as_deref())
        .unwrap_or(&default_selector_tags);

    let specs: &[GroupSpec] = outbound_options.map_or(&[], |opts| opts.group.as_slice());
    let named_groups = build_named_groups(
        specs,
        selectable_tags,
        &selectable_set,
        &raceable_tags,
        urltest_tag,
        selector_tags,
    )?;

    let selector_default = match outbound_options
        .and_then(|opts| opts.selector.as_ref())
        .and_then(|sel| sel.default)
    {
        Some(index) => resolve_selector_default(selectable_tags, index)?,
        None => urltest_tag,
    };

    let mut selector_members = Vec::with_capacity(selectable_tags.len() + 1);
    selector_members.push(urltest_tag.to_owned());
    selector_members.extend(selectable_tags.iter().cloned());

    let mut outbounds = Vec::with_capacity(selector_tags.len() + 1 + named_groups.len());
    for tag in selector_tags {
        outbounds.push(selector_outbound(
            tag,
            selector_members.clone(),
            selector_default,
        ));
    }
    outbounds.push(urltest);
    outbounds.extend(named_groups);

    Ok(GroupOutbounds {
        outbounds,
        warnings,
    })
}

fn build_named_groups(
    specs: &[GroupSpec],
    selectable_tags: &[String],
    selectable_set: &HashSet<&str>,
    raceable_tags: &[String],
    urltest_tag: &str,
    selector_tags: &[String],
) -> Result<Vec<Value>, ConvertError> {
    if specs.is_empty() {
        return Ok(Vec::new());
    }

    let mut taken: HashSet<String> =
        HashSet::with_capacity(selectable_set.len() + selector_tags.len() + specs.len() * 2 + 1);
    taken.extend(selectable_set.iter().map(|tag| (*tag).to_owned()));
    taken.insert(urltest_tag.to_owned());
    taken.extend(selector_tags.iter().cloned());

    for spec in specs {
        let race_tag = format!("urltest-{}", spec.tag);
        for candidate in [spec.tag.as_str(), race_tag.as_str()] {
            if !taken.insert(candidate.to_owned()) {
                return Err(ConvertError::GroupTagCollision {
                    tag: candidate.to_owned(),
                });
            }
        }
    }

    let raceable_set: HashSet<&str> = raceable_tags.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    for spec in specs {
        let mut members = Vec::new();
        let mut racers = Vec::new();
        for tag in selectable_tags {
            if spec
                .matcher
                .is_match(tag)
                .map_err(|err| ConvertError::GroupMatchFailed {
                    tag: spec.tag.clone(),
                    reason: err.to_string(),
                })?
            {
                if raceable_set.contains(tag.as_str()) {
                    racers.push(tag.clone());
                }
                members.push(tag.clone());
            }
        }

        // Unmatched groups degrade to aliasing urltest-proxy so route rules stay valid.
        let race_tag = if racers.is_empty() {
            None
        } else {
            Some(format!("urltest-{}", spec.tag))
        };
        let fallback = race_tag.as_deref().unwrap_or(urltest_tag);

        let mut selector_members = Vec::with_capacity(members.len() + 1);
        selector_members.push(fallback.to_owned());
        selector_members.extend(members);
        out.push(selector_outbound(&spec.tag, selector_members, fallback));

        if let Some(tag) = race_tag {
            out.push(urltest_outbound(&tag, racers));
        }
    }

    Ok(out)
}
