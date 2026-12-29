//! Orchestration for reading inputs, converting configs, and writing output.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use anyhow::{Context, Result};
use clash2sing_box_core::classify::{self, InputDocument};
use clash2sing_box_core::options::Options;
use clash2sing_box_core::{convert, merge, yaml};
use clash2sing_box_geo::EntryGeoOptions;
use serde_json::{Map, Value};
use tempfile::NamedTempFile;
use tokio::task::{self, JoinSet};

use crate::input;

const MAX_CONCURRENT_INPUTS: usize = 8;
const MAX_TOTAL_INPUT_BYTES: usize = 64 * 1024 * 1024;

/// Executes the `convert` subcommand against the given inputs and options.
pub(crate) async fn convert_action(
    inputs: Vec<String>,
    output: Option<String>,
    entry_geo_db: Option<String>,
    mut options: Options,
    quiet: bool,
) -> Result<()> {
    let documents = load_documents(inputs).await?;
    let classified = classify::classify_inputs(documents)?;
    let mut clash_input = merge::merge_objects(classified.clash);

    // Runs before `convert` so proxy groups filter on the finished entry-annotated names.
    let entry_warnings = if let Some(db_path) = entry_geo_db {
        let db =
            task::spawn_blocking(move || clash2sing_box_geo::read_country_db(Path::new(&db_path)))
                .await
                .context("Entry geo database loading task failed")??;
        let old_names = snapshot_proxy_names(&clash_input);
        let mut clash_value = Value::Object(clash_input);
        let warnings = clash2sing_box_geo::annotate_entry_geo(
            &mut clash_value,
            &EntryGeoOptions {
                locate: &db,
                resolver: None,
                concurrency: None,
            },
        )
        .await;
        let Value::Object(annotated) = clash_value else {
            unreachable!("clash_value started as Value::Object");
        };
        clash_input = annotated;
        rewrite_no_urltest_tags(&old_names, &clash_input, &mut options);
        warnings
    } else {
        Vec::new()
    };

    let singbox_input = merge::merge_objects(classified.singbox);
    let result = convert(&clash_input, &singbox_input, &options)?;

    if !quiet {
        write_warnings(&entry_warnings, &result.warnings)?;
    }
    let mut json =
        serde_json::to_string_pretty(&result.config).context("Failed to serialize output JSON")?;
    json.push('\n');

    match output.as_deref() {
        None | Some("-" | "stdout") => {
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(json.as_bytes())
                .context("Failed to write output to stdout")?;
        }
        Some(path) => {
            let path = path.to_owned();
            task::spawn_blocking(move || write_output_atomic(&path, json.as_bytes()))
                .await
                .context("Output writing task failed")??;
        }
    }

    Ok(())
}

async fn load_documents(inputs: Vec<String>) -> Result<Vec<InputDocument>> {
    let client = if inputs.iter().any(|src| input::is_http_url(src)) {
        Some(input::build_http_client()?)
    } else {
        None
    };

    let count = inputs.len();
    let mut ordered: Vec<Option<InputDocument>> = vec![None; count];
    let remaining_bytes = Arc::new(AtomicUsize::new(MAX_TOTAL_INPUT_BYTES));
    let mut tasks = JoinSet::new();
    let mut iter = inputs.into_iter().enumerate();

    loop {
        while tasks.len() < MAX_CONCURRENT_INPUTS
            && let Some((index, source)) = iter.next()
        {
            let client = client.clone();
            let remaining_bytes = Arc::clone(&remaining_bytes);
            tasks.spawn(async move {
                let content = input::read_input(
                    &source,
                    client.as_ref(),
                    input::MAX_INPUT_BYTES,
                    Some(&remaining_bytes),
                )
                .await?;
                let display = input::display_source(&source);
                let parse_label = display.clone();
                let value =
                    task::spawn_blocking(move || yaml::parse_document(&content, &parse_label))
                        .await
                        .context("Input parsing task failed")??;
                Ok::<(usize, InputDocument), anyhow::Error>((
                    index,
                    InputDocument {
                        source: display,
                        value,
                    },
                ))
            });
        }

        let Some(joined) = tasks.join_next().await else {
            break;
        };
        let (index, document) = joined.context("Input loading task failed")??;
        ordered[index] = Some(document);
    }

    Ok(ordered.into_iter().flatten().collect())
}

fn snapshot_proxy_names(clash_input: &Map<String, Value>) -> Vec<Option<String>> {
    clash_input
        .get("proxies")
        .and_then(Value::as_array)
        .map_or_default(|proxies| {
            proxies
                .iter()
                .map(|entry| {
                    entry
                        .as_object()
                        .and_then(|map| map.get("name"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .collect()
        })
}

fn rewrite_no_urltest_tags(
    old_names: &[Option<String>],
    clash_input: &Map<String, Value>,
    options: &mut Options,
) {
    let Some(outbound) = options.outbound.as_mut() else {
        return;
    };
    if outbound.no_urltest.is_empty() {
        return;
    }
    let Some(proxies) = clash_input.get("proxies").and_then(Value::as_array) else {
        return;
    };
    let mut renamed: HashMap<&str, Option<&str>> = HashMap::new();
    for (old, proxy) in old_names.iter().zip(proxies) {
        let (Some(old_name), Some(new_name)) = (
            old.as_deref(),
            proxy
                .as_object()
                .and_then(|map| map.get("name"))
                .and_then(Value::as_str),
        ) else {
            continue;
        };
        if old_name != new_name {
            renamed
                .entry(old_name)
                .and_modify(|slot| {
                    if *slot != Some(new_name) {
                        *slot = None;
                    }
                })
                .or_insert(Some(new_name));
        }
    }
    for tag in &mut outbound.no_urltest {
        if let Some(Some(new_name)) = renamed.get(tag.as_str()) {
            *tag = (*new_name).to_owned();
        }
    }
}

fn write_direct(target: &Path, display: &str, bytes: &[u8], create: bool) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(create)
        .truncate(create)
        .open(target)
        .with_context(|| format!("Failed to open {display} for writing"))?;
    file.write_all(bytes)
        .with_context(|| format!("Failed to write output to {display}"))?;
    file.flush()
        .with_context(|| format!("Failed to flush output to {display}"))?;
    Ok(())
}

fn write_output_atomic(path: &str, bytes: &[u8]) -> Result<()> {
    let requested = Path::new(path);
    let is_symlink =
        fs::symlink_metadata(requested).is_ok_and(|meta| meta.file_type().is_symlink());
    let target_meta = fs::metadata(requested).ok();

    // Preserve symlinks and support special files such as `/dev/null` or FIFOs.
    let target_path: PathBuf = if is_symlink {
        match target_meta.as_ref() {
            Some(meta) if meta.file_type().is_file() => fs::canonicalize(requested)
                .with_context(|| format!("Failed to resolve symlink {path}"))?,
            _ => return write_direct(requested, path, bytes, target_meta.is_none()),
        }
    } else if target_meta
        .as_ref()
        .is_some_and(|meta| !meta.file_type().is_file() && !meta.file_type().is_dir())
    {
        return write_direct(requested, path, bytes, false);
    } else {
        requested.to_path_buf()
    };

    let parent = target_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // `NamedTempFile` creates brand-new files with mode 0600 on Unix and atomically replaces targets.
    let mut temp = NamedTempFile::new_in(parent)
        .with_context(|| format!("Failed to create temporary output file near {path}"))?;
    if let Some(meta) = target_meta
        && meta.file_type().is_file()
    {
        temp.as_file()
            .set_permissions(meta.permissions())
            .with_context(|| format!("Failed to preserve permissions on {path}"))?;
    }
    temp.write_all(bytes)
        .with_context(|| format!("Failed to write temporary output file near {path}"))?;
    temp.flush()
        .with_context(|| format!("Failed to flush temporary output file near {path}"))?;
    temp.persist(&target_path)
        .map_err(|err| anyhow::anyhow!("Failed to replace {path}: {}", err.error))?;
    Ok(())
}

fn write_warnings(entry_warnings: &[String], convert_warnings: &[String]) -> Result<()> {
    if entry_warnings.is_empty() && convert_warnings.is_empty() {
        return Ok(());
    }
    let mut stderr = io::stderr().lock();
    for warning in entry_warnings.iter().chain(convert_warnings) {
        writeln!(stderr, "warning: {warning}").context("Failed to write warning to stderr")?;
    }
    Ok(())
}
