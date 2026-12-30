//! Orchestration for loading inputs, merging IR documents, annotating geo tags, and writing output.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use anyhow::{Context, Result};
use tempfile::NamedTempFile;
use tokio::task::{self, JoinSet};
use uniconverter_core::{Format, ParseOutput};
use uniconverter_geo::EntryGeoOptions;

use crate::command::ConvertRequest;
use crate::input;

const MAX_CONCURRENT_INPUTS: usize = 8;
const MAX_TOTAL_INPUT_BYTES: usize = 64 * 1024 * 1024;

/// Executes the `convert` subcommand against the validated request.
pub(crate) async fn convert_action(request: ConvertRequest, quiet: bool) -> Result<()> {
    let parsed_inputs = load_inputs(request.inputs, request.input_format).await?;

    let extra_nodes: usize = parsed_inputs
        .iter()
        .skip(1)
        .map(|parsed| parsed.document.nodes.len())
        .sum();
    let extra_warnings: usize = parsed_inputs
        .iter()
        .skip(1)
        .map(|parsed| parsed.warnings.len())
        .sum();
    let mut iter = parsed_inputs.into_iter();
    let first = iter.next().unwrap_or_default();
    let mut document = first.document;
    let mut warnings = first.warnings;
    document.nodes.reserve(extra_nodes);
    warnings.reserve(extra_warnings);
    for parsed in iter {
        document.nodes.extend(parsed.document.nodes);
        warnings.extend(parsed.warnings);
    }

    if let Some(db_path) = request.entry_geo_db {
        let db =
            task::spawn_blocking(move || uniconverter_geo::read_country_db(Path::new(&db_path)))
                .await
                .context("Entry geo database loading task failed")??;
        let geo_warnings = uniconverter_geo::annotate_entry_geo(
            &mut document,
            &EntryGeoOptions {
                locate: &db,
                resolver: None,
                concurrency: None,
            },
        )
        .await;
        warnings.extend(geo_warnings);
    }

    let emitted =
        uniconverter_core::emit_document(&document, request.target_format, &request.emit_options)?;
    warnings.extend(emitted.warnings);

    if !quiet {
        write_warnings(&warnings)?;
    }

    match request.output.as_deref() {
        None | Some("-" | "stdout") => {
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(emitted.content.as_bytes())
                .context("Failed to write output to stdout")?;
        }
        Some(path) => {
            let path = path.to_owned();
            let bytes = emitted.content.into_bytes();
            task::spawn_blocking(move || write_output_atomic(&path, &bytes))
                .await
                .context("Output writing task failed")??;
        }
    }

    Ok(())
}

async fn load_inputs(
    inputs: Vec<String>,
    input_format: Option<Format>,
) -> Result<Vec<ParseOutput>> {
    let client = if inputs.iter().any(|src| input::is_http_url(src)) {
        Some(input::build_http_client()?)
    } else {
        None
    };

    let mut ordered: Vec<Option<ParseOutput>> = vec![None; inputs.len()];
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
                let parsed = task::spawn_blocking(move || {
                    uniconverter_core::parse_input(&content, &display, input_format)
                })
                .await
                .context("Input parsing task failed")??;
                Ok::<(usize, ParseOutput), anyhow::Error>((index, parsed))
            });
        }

        let Some(joined) = tasks.join_next().await else {
            break;
        };
        let (index, parsed) = joined.context("Input loading task failed")??;
        ordered[index] = Some(parsed);
    }

    Ok(ordered.into_iter().flatten().collect())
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

fn write_warnings(warnings: &[String]) -> Result<()> {
    if warnings.is_empty() {
        return Ok(());
    }
    let mut stderr = io::stderr().lock();
    for warning in warnings {
        writeln!(stderr, "warning: {warning}").context("Failed to write warning to stderr")?;
    }
    Ok(())
}
