//! Reading CLI input sources from local files, stdin, or HTTP(S) URLs.

use std::fs::File;
use std::io::{self, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use reqwest::Client;
use reqwest::header::USER_AGENT;
use reqwest::redirect::Policy;
use tokio::sync::oneshot;
use tokio::task;
use url::Url;

const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 10;
const CLASH_USER_AGENT: &str = "ClashMeta";
const LOCAL_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Sentinel input argument selecting standard input.
pub(crate) const STDIN_SOURCE: &str = "-";

/// Maximum bytes read from a single input file, stdin stream, or HTTP response (32 MiB).
pub(crate) const MAX_INPUT_BYTES: usize = 32 * 1024 * 1024;

/// Returns `true` when `input` parses as an `http:` or `https:` URL.
pub(crate) fn is_http_url(input: &str) -> bool {
    Url::parse(input).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
}

/// Returns a redacted display label for HTTP(S) URLs (origin only), `"stdin"` for `"-"`, or the
/// path for local files.
pub(crate) fn display_source(source: &str) -> String {
    if source == STDIN_SOURCE {
        return "stdin".to_owned();
    }
    match Url::parse(source) {
        Ok(url) if matches!(url.scheme(), "http" | "https") => url.origin().ascii_serialization(),
        _ => source.to_owned(),
    }
}

/// Builds an HTTP client configured with a timeout, no automatic `Referer`, and no HTTPS downgrade.
pub(crate) fn build_http_client() -> Result<Client> {
    let redirect_policy = Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error("too many redirects");
        }
        let downgraded = attempt
            .previous()
            .iter()
            .any(|prev| prev.scheme() == "https")
            && attempt.url().scheme() == "http";
        if downgraded {
            return attempt.error("refusing HTTPS to HTTP redirect");
        }
        attempt.follow()
    });

    let client = Client::builder()
        .timeout(HTTP_TIMEOUT)
        .referer(false)
        .redirect(redirect_policy)
        .build()?;
    Ok(client)
}

/// Reads a single configuration source from stdin, disk, or HTTP(S) GET within `max_bytes`.
///
/// When `remaining_total` is provided, every accepted byte is reserved from the shared budget
/// before buffering so concurrent reads cannot exceed the combined input limit.
pub(crate) async fn read_input(
    source: &str,
    client: Option<&Client>,
    max_bytes: usize,
    remaining_total: Option<&Arc<AtomicUsize>>,
) -> Result<String> {
    if source == STDIN_SOURCE {
        let budget = remaining_total.map(Arc::clone);
        let (tx, rx) = oneshot::channel();
        // Read stdin on a detached OS thread because blocking stdin reads cannot be cancelled
        // and would otherwise stall Tokio runtime shutdown after another input fails.
        thread::Builder::new()
            .name("stdin-reader".to_owned())
            .spawn(move || {
                let mut stdin = io::stdin().lock();
                let result = read_sync_bounded(&mut stdin, "stdin", max_bytes, budget.as_ref());
                drop(stdin);
                drop(tx.send(result));
            })
            .map_err(|err| anyhow!("Failed to spawn stdin reader thread: {err}"))?;
        return rx
            .await
            .map_err(|_| anyhow!("Stdin reader thread exited unexpectedly"))?;
    }

    let display = display_source(source);
    if !is_http_url(source) {
        let path = source.to_owned();
        let budget = remaining_total.map(Arc::clone);
        return task::spawn_blocking(move || {
            let mut file =
                File::open(&path).map_err(|err| anyhow!("Failed to read {path}: {err}"))?;
            read_sync_bounded(&mut file, &path, max_bytes, budget.as_ref())
        })
        .await
        .map_err(|err| anyhow!("File reading task failed: {err}"))?;
    }

    let own_client;
    let http_client = if let Some(existing) = client {
        existing
    } else {
        own_client = build_http_client()?;
        &own_client
    };

    let mut response = http_client
        .get(source)
        .header(USER_AGENT, CLASH_USER_AGENT)
        .send()
        .await
        .map_err(|err| anyhow!("Failed to fetch {display}: {}", err.without_url()))?;

    // Reject error pages before parsing so HTML bodies do not produce misleading parse errors.
    let status = response.status();
    if !status.is_success() {
        let code = status.as_u16();
        if let Some(reason) = status.canonical_reason() {
            bail!("Failed to fetch {display}: {code} {reason}");
        }
        bail!("Failed to fetch {display}: {code}");
    }

    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            bail!("Response from {display} exceeds maximum allowed size ({max_bytes} bytes)");
        }
        if let Some(budget) = remaining_total
            && len > budget.load(Ordering::Acquire) as u64
        {
            bail!("Combined input size exceeds maximum allowed budget");
        }
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        anyhow!(
            "Failed to read response body from {display}: {}",
            err.without_url()
        )
    })? {
        let next_len = bytes.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            bail!("Response from {display} exceeds maximum allowed size ({max_bytes} bytes)");
        }
        reserve_total_budget(remaining_total, chunk.len())?;
        bytes.extend_from_slice(&chunk);
    }

    String::from_utf8(bytes)
        .map_err(|err| anyhow!("Response from {display} is not valid UTF-8: {err}"))
}

fn reserve_total_budget(remaining_total: Option<&Arc<AtomicUsize>>, len: usize) -> Result<()> {
    let Some(budget) = remaining_total else {
        return Ok(());
    };
    budget
        .try_update(Ordering::AcqRel, Ordering::Acquire, |available| {
            available.checked_sub(len)
        })
        .map_err(|_| anyhow!("Combined input size exceeds maximum allowed budget"))?;
    Ok(())
}

pub(crate) fn read_sync_bounded<R: Read>(
    reader: &mut R,
    label: &str,
    max_bytes: usize,
    remaining_total: Option<&Arc<AtomicUsize>>,
) -> Result<String> {
    let mut bytes = Vec::new();
    let mut buf = vec![0_u8; LOCAL_READ_CHUNK_BYTES];
    loop {
        let read_len = reader
            .read(&mut buf)
            .map_err(|err| anyhow!("Failed to read {label}: {err}"))?;
        if read_len == 0 {
            break;
        }
        let next_len = bytes.len().saturating_add(read_len);
        if next_len > max_bytes {
            bail!("{label} exceeds maximum allowed size ({max_bytes} bytes)");
        }
        reserve_total_budget(remaining_total, read_len)?;
        bytes.extend_from_slice(&buf[..read_len]);
    }
    String::from_utf8(bytes).map_err(|err| anyhow!("{label} is not valid UTF-8: {err}"))
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::NamedTempFile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn accepts_http_and_https_urls_case_insensitively() {
        for input in [
            "https://example.com/c.yaml",
            "http://example.com",
            "HTTP://EXAMPLE.COM",
        ] {
            assert!(is_http_url(input), "expected HTTP URL for {input}");
        }
    }

    #[test]
    fn rejects_non_http_inputs() {
        for input in [
            "-",
            "./crates/uniconverter-core/tests/fixtures/clash.yaml",
            "/abs/path.yaml",
            "ftp://example.com",
            r"C:\win\path.yaml",
            "not a url",
        ] {
            assert!(!is_http_url(input), "expected non-HTTP input for {input}");
        }
    }

    #[test]
    fn redacts_http_url_credentials_path_and_query_and_labels_stdin() {
        assert_eq!(
            display_source("https://user:pass@example.com:8443/sub?token=secret#frag"),
            "https://example.com:8443"
        );
        assert_eq!(display_source(STDIN_SOURCE), "stdin");
        assert_eq!(
            display_source("./crates/uniconverter-core/tests/fixtures/clash.yaml"),
            "./crates/uniconverter-core/tests/fixtures/clash.yaml"
        );
    }

    #[tokio::test]
    async fn enforces_local_file_and_reader_size_and_total_budget_limits() {
        let mut temp = NamedTempFile::new().unwrap();
        temp.write_all(b"0123456789abcdef").unwrap();
        let path = temp.path().to_str().unwrap();

        let err = read_input(path, None, 8, None).await.unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum allowed size"),
            "unexpected error: {err}"
        );

        let budget = Arc::new(AtomicUsize::new(10));
        let mut first = b"012345".as_slice();
        assert_eq!(
            read_sync_bounded(&mut first, "stdin", 16, Some(&budget)).unwrap(),
            "012345"
        );
        assert_eq!(budget.load(Ordering::Acquire), 4);

        let mut second = b"6789ab".as_slice();
        let budget_err = read_sync_bounded(&mut second, "stdin", 16, Some(&budget)).unwrap_err();
        assert!(
            budget_err
                .to_string()
                .contains("Combined input size exceeds maximum allowed budget"),
            "unexpected error: {budget_err}"
        );

        let mut oversized_stdin = b"0123456789abcdef".as_slice();
        let stdin_err = read_sync_bounded(&mut oversized_stdin, "stdin", 8, None).unwrap_err();
        assert!(
            stdin_err
                .to_string()
                .contains("stdin exceeds maximum allowed size"),
            "unexpected error: {stdin_err}"
        );
    }

    #[tokio::test]
    async fn rejects_oversized_and_error_http_responses_without_leaking_query() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 512];
            assert!(sock.read(&mut buf).await.unwrap() > 0, "expected request");
            sock.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();

            let (mut sock, _) = listener.accept().await.unwrap();
            assert!(sock.read(&mut buf).await.unwrap() > 0, "expected request");
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n0123456789abcdef",
            )
            .await
            .unwrap();

            let (mut sock, _) = listener.accept().await.unwrap();
            assert!(sock.read(&mut buf).await.unwrap() > 0, "expected request");
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        });

        let url = format!("http://{addr}/sub?token=supersecret");
        let client = build_http_client().unwrap();

        let not_found = read_input(&url, Some(&client), 8, None).await.unwrap_err();
        let msg = not_found.to_string();
        assert!(msg.contains("404 Not Found"), "unexpected error: {msg}");
        assert!(!msg.contains("supersecret"), "token leaked: {msg}");

        let too_large = read_input(&url, Some(&client), 8, None).await.unwrap_err();
        let msg = too_large.to_string();
        assert!(
            msg.contains("exceeds maximum allowed size"),
            "unexpected error: {msg}"
        );
        assert!(!msg.contains("supersecret"), "token leaked: {msg}");

        let chunked_too_large = read_input(&url, Some(&client), 8, None).await.unwrap_err();
        let msg = chunked_too_large.to_string();
        assert!(
            msg.contains("exceeds maximum allowed size"),
            "unexpected error: {msg}"
        );
        assert!(!msg.contains("supersecret"), "token leaked: {msg}");

        server.await.unwrap();
    }
}
