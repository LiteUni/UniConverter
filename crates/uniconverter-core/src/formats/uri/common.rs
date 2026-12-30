//! Shared URI parsing, percent-encoding, query-string, and formatting helpers.

use std::time::Duration;

use percent_encoding::{AsciiSet, CONTROLS};
use url::{Host, Url};

use crate::ir::{IrNode, IrProtocol, PortRange, ShadowTlsProxy, TlsOptions};

/// Characters percent-encoded in URI fragments (`#tag`).
const FRAGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'`');

/// Characters percent-encoded in URI userinfo fields (usernames, passwords, UUIDs, keys).
const USERINFO_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Characters percent-encoded in SIP002 `plugin=` query values.
pub(crate) const PLUGIN_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'+')
    .add(b'/')
    .add(b';')
    .add(b'=')
    .add(b'?')
    .add(b'\\');

/// Parsed components of a proxy share URI before protocol-specific interpretation.
pub(crate) struct ParsedUri {
    pub(crate) raw_userinfo: Option<String>,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) query: QueryParams,
    pub(crate) fragment: Option<String>,
}

/// Inline ShadowTLS parameters parsed from `shadow-tls-*` URI query keys.
pub(crate) struct InlineShadowTlsSpec {
    pub(crate) version: u8,
    pub(crate) password: Option<String>,
    pub(crate) sni: Option<String>,
}

impl ParsedUri {
    /// Parses a proxy URI requiring a valid host, explicit non-zero port, and empty or `/` path.
    ///
    /// Pass `allow_raw_userinfo_slash = true` for schemes such as `wireguard://` where external
    /// generators sometimes embed unencoded Base64 `/` characters before `@`.
    pub(crate) fn parse(raw: &str, allow_raw_userinfo_slash: bool) -> Result<Self, &'static str> {
        Self::parse_inner(raw, allow_raw_userinfo_slash, None)
    }

    /// Parses a proxy URI whose port defaults to `default_port` when omitted from the authority.
    pub(crate) fn parse_with_default_port(
        raw: &str,
        default_port: u16,
    ) -> Result<Self, &'static str> {
        Self::parse_inner(raw, false, Some(default_port))
    }

    fn parse_inner(
        raw: &str,
        allow_raw_userinfo_slash: bool,
        default_port: Option<u16>,
    ) -> Result<Self, &'static str> {
        let (before_hash, raw_fragment) = raw
            .split_once('#')
            .map_or((raw, None), |(l, r)| (l, Some(r)));
        let (before_query, raw_query) = before_hash
            .split_once('?')
            .map_or((before_hash, None), |(l, r)| (l, Some(r)));
        let (raw_scheme, rest) = before_query
            .split_once("://")
            .ok_or("missing scheme separator")?;
        let scheme = raw_scheme.to_ascii_lowercase();

        let (raw_userinfo, host, port) = if allow_raw_userinfo_slash {
            parse_authority_with_raw_userinfo(rest)?
        } else {
            parse_authority_via_url(&scheme, rest, default_port)?
        };

        let query = QueryParams::parse(raw_query.unwrap_or(""));
        let fragment = raw_fragment
            .map(percent_decode)
            .transpose()?
            .map(|tag| tag.trim().to_owned())
            .filter(|tag| !tag.is_empty());

        Ok(Self {
            raw_userinfo,
            host,
            port,
            query,
            fragment,
        })
    }

    /// Returns the decoded fragment tag, or a secret-free fallback built from scheme and endpoint.
    pub(crate) fn tag_or_default(&self, scheme: &str) -> String {
        self.fragment
            .clone()
            .unwrap_or_else(|| format!("{scheme}-{}", format_host_port(&self.host, self.port)))
    }
}

/// Ordered query parameter list backed by `form_urlencoded`.
#[derive(Debug, Default)]
pub(crate) struct QueryParams {
    pairs: Vec<(String, String)>,
}

impl QueryParams {
    pub(crate) fn parse(raw: &str) -> Self {
        if raw.is_empty() {
            return Self::default();
        }
        let pairs = form_urlencoded::parse(raw.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        Self { pairs }
    }

    /// Returns the last non-empty value for exact key `name`.
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.pairs
            .iter()
            .rev()
            .find(|(k, v)| k == name && !v.is_empty())
            .map(|(_, v)| v.as_str())
    }

    /// Returns the last non-empty value matching any candidate key.
    pub(crate) fn get_any(&self, names: &[&str]) -> Option<&str> {
        self.pairs
            .iter()
            .rev()
            .find(|(k, v)| !v.is_empty() && names.iter().any(|name| k == name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns all non-empty values matching any candidate key in order.
    pub(crate) fn get_all_any(&self, names: &[&str]) -> Vec<&str> {
        self.pairs
            .iter()
            .filter(|(k, v)| !v.is_empty() && names.iter().any(|name| k == name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Returns `true` when any parameter key matches one of `names` (even if value is empty).
    pub(crate) fn has_any(&self, names: &[&str]) -> bool {
        self.pairs
            .iter()
            .any(|(k, _)| names.iter().any(|name| k == name))
    }

    /// Parses an optional boolean parameter matching any candidate key.
    pub(crate) fn get_bool_any(&self, names: &[&str]) -> Result<Option<bool>, &'static str> {
        let Some(raw) = self.get_any(names) else {
            return Ok(None);
        };
        parse_bool(raw).map(Some)
    }

    /// Parses an optional `u32` parameter matching any candidate key.
    pub(crate) fn get_u32_any(&self, names: &[&str]) -> Result<Option<u32>, &'static str> {
        let Some(raw) = self.get_any(names) else {
            return Ok(None);
        };
        raw.trim()
            .parse::<u32>()
            .map(Some)
            .map_err(|_err| "invalid integer query parameter")
    }

    /// Parses an optional `u16` parameter matching any candidate key.
    pub(crate) fn get_u16_any(&self, names: &[&str]) -> Result<Option<u16>, &'static str> {
        let Some(raw) = self.get_any(names) else {
            return Ok(None);
        };
        raw.trim()
            .parse::<u16>()
            .map(Some)
            .map_err(|_err| "invalid integer query parameter")
    }

    /// Parses an optional `u8` parameter matching any candidate key.
    pub(crate) fn get_u8_any(&self, names: &[&str]) -> Result<Option<u8>, &'static str> {
        let Some(raw) = self.get_any(names) else {
            return Ok(None);
        };
        raw.trim()
            .parse::<u8>()
            .map(Some)
            .map_err(|_err| "invalid integer query parameter")
    }

    /// Parses an optional Base64-safe parameter, restoring `+` decoded as space by form parsing.
    pub(crate) fn get_base64_any(&self, names: &[&str]) -> Option<String> {
        self.get_any(names).map(restore_base64_plus)
    }
}

/// Builds URL-encoded query strings in deterministic insertion order.
#[derive(Debug, Default)]
pub(crate) struct QueryBuilder {
    pairs: Vec<(String, String)>,
}

impl QueryBuilder {
    pub(crate) fn push(&mut self, key: &str, value: impl Into<String>) {
        self.pairs.push((key.to_owned(), value.into()));
    }

    pub(crate) fn push_opt(&mut self, key: &str, value: Option<&str>) {
        if let Some(val) = value
            && !val.is_empty()
        {
            self.push(key, val);
        }
    }

    pub(crate) fn push_bool_flag(&mut self, key: &str, enabled: bool) {
        if enabled {
            self.push(key, "1");
        }
    }

    pub(crate) fn finish(&self) -> String {
        if self.pairs.is_empty() {
            return String::new();
        }
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (key, value) in &self.pairs {
            ser.append_pair(key, value);
        }
        ser.finish()
    }
}

/// Parses an authority+path string through `url::Url`, enforcing an empty or `/` path and a
/// valid non-zero port (defaulting to `default_port` only when supplied by the scheme).
fn parse_authority_via_url(
    scheme: &str,
    rest: &str,
    default_port: Option<u16>,
) -> Result<(Option<String>, String, u16), &'static str> {
    let synthetic = format!("{scheme}://{rest}");
    let url = Url::parse(&synthetic).map_err(|_err| "invalid URI syntax")?;
    if !url.path().is_empty() && url.path() != "/" {
        return Err("URI must not include a path");
    }

    let authority = rest.split_once('/').map_or(rest, |(auth, _)| auth);
    let (raw_userinfo, host_port) = authority
        .rsplit_once('@')
        .map_or((None, authority), |(u, h)| (Some(u.to_owned()), h));

    let port = parse_port(host_port, default_port)?;
    let host = extract_host(&url)?;
    Ok((raw_userinfo, host, port))
}

/// Parses authority+path where unencoded `/` may appear inside Base64 userinfo before `@`.
fn parse_authority_with_raw_userinfo(
    rest: &str,
) -> Result<(Option<String>, String, u16), &'static str> {
    let (raw_userinfo, host_and_path) = rest
        .rsplit_once('@')
        .map_or((None, rest), |(u, h)| (Some(u.to_owned()), h));
    let (host_port, path) = host_and_path
        .split_once('/')
        .map_or((host_and_path, ""), |(h, p)| (h, p));
    if !path.is_empty() {
        return Err("URI must not include a path");
    }
    let (host, port) = parse_host_port(host_port)?;
    Ok((raw_userinfo, host, port))
}

/// Parses a `host:port` or `[ipv6]:port` string requiring an explicit port in `1..=65535`.
pub(crate) fn parse_host_port(host_port: &str) -> Result<(String, u16), &'static str> {
    let port = parse_port(host_port, None)?;
    let synthetic = format!("http://{host_port}");
    let url = Url::parse(&synthetic).map_err(|_err| "invalid host or port")?;
    let host = extract_host(&url)?;
    Ok((host, port))
}

/// Extracts a non-zero port from a `host[:port]` or `[ipv6][:port]` authority segment.
fn parse_port(host_port: &str, default_port: Option<u16>) -> Result<u16, &'static str> {
    let port_str = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let (_, tail) = after_bracket
            .split_once(']')
            .ok_or("unclosed IPv6 bracket")?;
        if let Some(port) = tail.strip_prefix(':') {
            port
        } else if tail.is_empty() {
            return default_port.ok_or("missing explicit port");
        } else {
            return Err("invalid host or port");
        }
    } else if let Some((_, tail)) = host_port.rsplit_once(':') {
        tail
    } else {
        return default_port.ok_or("missing explicit port");
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid port");
    }
    let port = port_str.parse::<u16>().map_err(|_err| "invalid port")?;
    if port == 0 {
        return Err("port must be in 1..=65535");
    }
    Ok(port)
}

fn extract_host(url: &Url) -> Result<String, &'static str> {
    match url.host() {
        Some(Host::Domain(domain)) if !domain.is_empty() => Ok(domain.to_owned()),
        Some(Host::Ipv4(ip)) => Ok(ip.to_string()),
        Some(Host::Ipv6(ip)) => Ok(ip.to_string()),
        _ => Err("missing host"),
    }
}

/// Restores `+` characters turned into spaces by `application/x-www-form-urlencoded` parsing.
pub(crate) fn restore_base64_plus(raw: &str) -> String {
    raw.replace(' ', "+")
}

/// Percent-decodes a UTF-8 URI component.
pub(crate) fn percent_decode(raw: &str) -> Result<String, &'static str> {
    percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map(std::borrow::Cow::into_owned)
        .map_err(|_err| "invalid UTF-8 percent-encoding")
}

/// Percent-encodes a URI fragment (`#tag`).
pub(crate) fn encode_fragment(raw: &str) -> String {
    percent_encoding::utf8_percent_encode(raw, FRAGMENT_ENCODE_SET).to_string()
}

/// Percent-encodes a URI userinfo component.
pub(crate) fn encode_userinfo(raw: &str) -> String {
    percent_encoding::utf8_percent_encode(raw, USERINFO_ENCODE_SET).to_string()
}

/// Formats `host:port`, bracketing bare IPv6 literals.
pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Assembles a complete share URI from its scheme, optional userinfo, endpoint, query, and tag.
pub(crate) fn format_uri(
    scheme: &str,
    userinfo: Option<&str>,
    host: &str,
    port: u16,
    query: &QueryBuilder,
    tag: &str,
) -> String {
    let mut out = String::new();
    out.push_str(scheme);
    out.push_str("://");
    if let Some(info) = userinfo
        && !info.is_empty()
    {
        out.push_str(info);
        out.push('@');
    }
    out.push_str(&format_host_port(host, port));
    let qs = query.finish();
    if !qs.is_empty() {
        out.push('?');
        out.push_str(&qs);
    }
    if !tag.is_empty() {
        out.push('#');
        out.push_str(&encode_fragment(tag));
    }
    out
}

/// Parses common boolean string literals (`1`/`0`, `true`/`false`, `yes`/`no`).
pub(crate) fn parse_bool(raw: &str) -> Result<bool, &'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        _ => Err("invalid boolean value"),
    }
}

/// Parses a comma-separated list, trimming whitespace and dropping empty items.
pub(crate) fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Parses comma-separated port numbers or dash-separated ranges (such as `"20000-30000,40000"`).
pub(crate) fn parse_port_ranges(raw: &str) -> Result<Vec<PortRange>, &'static str> {
    let mut ranges = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((start_s, end_s)) = item.split_once('-') {
            let start = start_s
                .trim()
                .parse::<u16>()
                .map_err(|_err| "invalid port range")?;
            let end = end_s
                .trim()
                .parse::<u16>()
                .map_err(|_err| "invalid port range")?;
            if start == 0 || end == 0 || start > end {
                return Err("invalid port range");
            }
            ranges.push(PortRange { start, end });
        } else {
            let port = item.parse::<u16>().map_err(|_err| "invalid port range")?;
            if port == 0 {
                return Err("invalid port range");
            }
            ranges.push(PortRange {
                start: port,
                end: port,
            });
        }
    }
    Ok(ranges)
}

/// Parses a bandwidth specification in Mbps (accepting bare integers or suffixes like `"50 Mbps"`).
pub(crate) fn parse_mbps(raw: &str) -> Result<u64, &'static str> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let num = lower
        .strip_suffix("mbps")
        .or_else(|| lower.strip_suffix("m"))
        .unwrap_or(&lower)
        .trim();
    num.parse::<u64>().map_err(|_err| "invalid bandwidth value")
}

/// Parses a duration such as `"30s"`, `"2m"`, `"500ms"`, or a bare integer number of seconds.
pub(crate) fn parse_duration(raw: &str) -> Result<Duration, &'static str> {
    let trimmed = raw.trim();
    if let Some(ms) = trimmed.strip_suffix("ms") {
        let val = ms
            .trim()
            .parse::<u64>()
            .map_err(|_err| "invalid duration")?;
        return Ok(Duration::from_millis(val));
    }
    if let Some(secs) = trimmed.strip_suffix('s') {
        let val = secs
            .trim()
            .parse::<u64>()
            .map_err(|_err| "invalid duration")?;
        return Ok(Duration::from_secs(val));
    }
    if let Some(mins) = trimmed.strip_suffix('m') {
        let val = mins
            .trim()
            .parse::<u64>()
            .map_err(|_err| "invalid duration")?;
        return val
            .checked_mul(60)
            .map(Duration::from_secs)
            .ok_or("duration overflow");
    }
    if let Some(hours) = trimmed.strip_suffix('h') {
        let val = hours
            .trim()
            .parse::<u64>()
            .map_err(|_err| "invalid duration")?;
        return val
            .checked_mul(3600)
            .map(Duration::from_secs)
            .ok_or("duration overflow");
    }
    let secs = trimmed.parse::<u64>().map_err(|_err| "invalid duration")?;
    Ok(Duration::from_secs(secs))
}

/// Formats a [`Duration`] concisely as `"{secs}s"` or `"{millis}ms"`.
pub(crate) fn format_duration(duration: Duration) -> String {
    if duration.subsec_nanos() == 0 {
        format!("{}s", duration.as_secs())
    } else {
        format!("{}ms", duration.as_millis())
    }
}

/// Parses a ShadowTLS version (`1..=3`) and validates password presence for versions 2 and 3.
pub(crate) fn validate_shadowtls(version: u8, password: Option<&str>) -> Result<(), &'static str> {
    if !(1..=3).contains(&version) {
        return Err("shadow-tls version must be 1, 2, or 3");
    }
    if version >= 2 && password.is_none_or(str::is_empty) {
        return Err("shadow-tls version 2/3 requires password");
    }
    Ok(())
}

/// Parses inline `shadow-tls-password` / `shadow-tls-version` / `shadow-tls-sni` query parameters.
pub(crate) fn parse_inline_shadowtls_query(
    query: &QueryParams,
) -> Result<Option<InlineShadowTlsSpec>, &'static str> {
    let password = query.get("shadow-tls-password").map(str::to_owned);
    let version_opt = query.get_u8_any(&["shadow-tls-version"])?;
    let sni = query.get("shadow-tls-sni").map(str::to_owned);
    if password.is_none() && version_opt.is_none() && sni.is_none() {
        return Ok(None);
    }
    let version = version_opt.unwrap_or(3);
    validate_shadowtls(version, password.as_deref())?;
    Ok(Some(InlineShadowTlsSpec {
        version,
        password,
        sni,
    }))
}

/// Constructs an auxiliary [`ShadowTlsProxy`] node paired with an inner node sharing `server:port`.
pub(crate) fn build_shadowtls_node(
    inner_tag: &str,
    server: &str,
    port: u16,
    spec: InlineShadowTlsSpec,
) -> IrNode {
    let mut node = IrNode::new(
        format!("{inner_tag}-shadowtls"),
        IrProtocol::ShadowTls(ShadowTlsProxy {
            server: server.to_owned(),
            port,
            version: spec.version,
            password: spec.password,
            tls: TlsOptions {
                enabled: true,
                server_name: spec.sni,
                ..TlsOptions::default()
            },
        }),
    );
    node.auxiliary = true;
    node
}

/// Validates that a `ShadowTls` shell can be encoded losslessly into inline URI parameters.
pub(crate) fn validate_shadowtls_for_emit(
    stls_node: &IrNode,
    stls: &ShadowTlsProxy,
) -> Result<(), &'static str> {
    if stls_node.dial.detour.is_some() {
        return Err("outer shadowtls node itself has a detour");
    }
    validate_shadowtls(stls.version, stls.password.as_deref())?;
    let tls = &stls.tls;
    if tls.insecure
        || !tls.alpn.is_empty()
        || !tls.pinned_cert_sha256.is_empty()
        || tls.client_identity.is_some()
        || !tls.ca_certificate_pem.is_empty()
        || tls.utls_fingerprint.is_some()
        || tls.reality.is_some()
        || tls.ech.is_some()
    {
        return Err("shadowtls TLS options cannot be represented in URI");
    }
    Ok(())
}

/// Appends inline `shadow-tls-password`, `shadow-tls-version`, and `shadow-tls-sni` parameters.
pub(crate) fn emit_inline_shadowtls_query(stls: &ShadowTlsProxy, builder: &mut QueryBuilder) {
    builder.push_opt("shadow-tls-password", stls.password.as_deref());
    builder.push("shadow-tls-version", stls.version.to_string());
    builder.push_opt("shadow-tls-sni", stls.tls.server_name.as_deref());
}

/// Escapes `;`, `=`, and `\` for SIP003 plugin option strings.
pub(crate) fn escape_sip003(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, ';' | '=' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Splits a SIP003 plugin string on unescaped `;`, unescaping backslash-escaped delimiters.
pub(crate) fn split_sip003_segments(raw: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ';' {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    if escaped {
        cur.push('\\');
    }
    parts.push(cur);
    parts
}
