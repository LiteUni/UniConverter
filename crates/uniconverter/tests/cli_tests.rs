//! End-to-end CLI binary integration tests for `uniconverter`.

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::process::{Command, Output, Stdio};
    use std::{fs, thread};

    use tempfile::TempDir;
    use uniconverter_core::ir::IpStrategy;
    use uniconverter_core::wire::base64_text::{self, MAX_BASE64_OUTPUT_BYTES};
    use uniconverter_core::{Format, parse_input};

    const BIN: &str = env!("CARGO_BIN_EXE_uniconverter");

    const CLASH_INPUT: &str = "proxies:
  - name: clash-ss
    type: ss
    server: 198.51.100.1
    port: 8388
    cipher: aes-256-gcm
    password: pw1
    ip-version: ipv4-prefer
";

    const URI_INPUT: &str =
        "trojan://tr-pass@tr.example.com:443?security=tls&sni=tr.example.com#uri-trojan\n";

    const XRAY_INPUT: &str = r#"{
  "outbounds": [
    {
      "tag": "xray-vless",
      "protocol": "vless",
      "settings": {
        "vnext": [{
          "address": "vl.example.com",
          "port": 443,
          "users": [{
            "id": "11111111-1111-1111-1111-111111111111",
            "encryption": "none"
          }]
        }]
      },
      "streamSettings": {
        "network": "tcp",
        "security": "tls",
        "tlsSettings": { "serverName": "vl.example.com" }
      }
    }
  ]
}"#;

    fn run_cli(args: &[&str], stdin_data: Option<&str>) -> Output {
        let mut cmd = Command::new(BIN);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().unwrap();
        if let Some(data) = stdin_data {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(data.as_bytes()).unwrap();
        }
        child.wait_with_output().unwrap()
    }

    fn write_file(dir: &TempDir, name: &str, content: &str) -> String {
        let path = dir.path().join(name);
        fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_owned()
    }

    #[test]
    fn merges_heterogeneous_inputs_with_auto_detection_and_stdin() {
        let dir = TempDir::new().unwrap();
        let clash_path = write_file(&dir, "clash.yaml", CLASH_INPUT);
        let uri_path = write_file(&dir, "nodes.txt", URI_INPUT);

        let out = run_cli(
            &[
                "convert",
                "--from",
                "auto",
                "--to",
                "clash",
                &clash_path,
                &uri_path,
                "-",
            ],
            Some(XRAY_INPUT),
        );
        assert!(
            out.status.success(),
            "status={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            stdout.starts_with("proxies:\n"),
            "expected YAML default output, got:\n{stdout}"
        );
        assert!(!stdout.contains("proxy-groups"));

        let parsed = parse_input(&stdout, "out.yaml", Some(Format::Clash)).unwrap();
        let tags: Vec<&str> = parsed
            .document
            .nodes
            .iter()
            .map(|n| n.tag.as_str())
            .collect();
        assert_eq!(tags, vec!["clash-ss", "uri-trojan", "xray-vless"]);
    }

    #[test]
    fn switches_clash_output_format_via_json_flag_and_extension() {
        let dir = TempDir::new().unwrap();
        let in_path = write_file(&dir, "in.yaml", CLASH_INPUT);
        let json_out_path = dir.path().join("OUT.JSON");
        let yaml_out_path = dir.path().join("out.yaml");

        let flag_out = run_cli(&["convert", "--to", "clash", "--json", &in_path], None);
        assert!(
            flag_out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&flag_out.stderr)
        );
        let flag_text = String::from_utf8(flag_out.stdout).unwrap();
        assert!(
            flag_text.trim_start().starts_with('{'),
            "expected JSON with --json:\n{flag_text}"
        );

        let ext_out = run_cli(
            &[
                "convert",
                "--to",
                "clash",
                "-o",
                json_out_path.to_str().unwrap(),
                &in_path,
            ],
            None,
        );
        assert!(
            ext_out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&ext_out.stderr)
        );
        let ext_text = fs::read_to_string(&json_out_path).unwrap();
        assert!(
            ext_text.trim_start().starts_with('{'),
            "expected JSON for .JSON path:\n{ext_text}"
        );

        let yaml_out = run_cli(
            &[
                "convert",
                "--to",
                "clash",
                "-o",
                yaml_out_path.to_str().unwrap(),
                &in_path,
            ],
            None,
        );
        assert!(
            yaml_out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&yaml_out.stderr)
        );
        let yaml_text = fs::read_to_string(&yaml_out_path).unwrap();
        assert!(
            yaml_text.starts_with("proxies:\n"),
            "expected YAML for .yaml path:\n{yaml_text}"
        );
    }

    #[test]
    fn emits_base64_uris_and_singbox_domain_resolver_tag() {
        let dir = TempDir::new().unwrap();
        let in_path = write_file(&dir, "in.yaml", CLASH_INPUT);

        let uri_out = run_cli(&["convert", "--to", "uri", "--base64", &in_path], None);
        assert!(
            uri_out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&uri_out.stderr)
        );
        let encoded = String::from_utf8(uri_out.stdout).unwrap();
        assert!(
            !encoded.contains("://"),
            "expected Base64 URI output, got:\n{encoded}"
        );
        let decoded = base64_text::decode_utf8(&encoded, MAX_BASE64_OUTPUT_BYTES).unwrap();
        assert!(
            decoded.starts_with("ss://"),
            "expected decoded ss URI, got:\n{decoded}"
        );

        let sb_out = run_cli(
            &[
                "convert",
                "--to",
                "sing-box",
                "--domain-resolver-tag",
                "dns-local",
                &in_path,
            ],
            None,
        );
        assert!(
            sb_out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&sb_out.stderr)
        );
        let sb_text = String::from_utf8(sb_out.stdout).unwrap();
        assert!(
            sb_text.contains("\"server\": \"dns-local\""),
            "expected domain_resolver server tag in sing-box output:\n{sb_text}"
        );
        let parsed = parse_input(&sb_text, "sb.json", Some(Format::SingBox)).unwrap();
        assert_eq!(parsed.document.nodes.len(), 1);
        assert_eq!(
            parsed.document.nodes[0].dial.ip_version,
            Some(IpStrategy::PreferIpv4)
        );
    }

    #[test]
    fn quiet_flag_suppresses_warnings_on_stderr() {
        let warning_input = "proxies:\n  - name: unsupported-node\n    type: carrier-pigeon\n";

        let noisy = run_cli(&["convert", "--to", "clash", "-"], Some(warning_input));
        assert!(
            noisy.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&noisy.stderr)
        );
        let noisy_stderr = String::from_utf8(noisy.stderr).unwrap();
        assert!(
            noisy_stderr.contains("warning:"),
            "expected warning without --quiet, got:\n{noisy_stderr}"
        );

        let quiet = run_cli(
            &["convert", "--quiet", "--to", "clash", "-"],
            Some(warning_input),
        );
        assert!(
            quiet.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&quiet.stderr)
        );
        assert_eq!(
            String::from_utf8(quiet.stderr).unwrap(),
            "",
            "expected empty stderr with --quiet"
        );
    }

    #[cfg(unix)]
    fn set_file_mode(path: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;

        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(mode);
        fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(unix)]
    fn assert_file_mode(path: &std::path::Path, expected_mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;

        let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, expected_mode,
            "expected overwritten file mode to be preserved"
        );
    }

    #[test]
    fn creates_and_atomically_overwrites_output_file_preserving_mode() {
        let dir = TempDir::new().unwrap();
        let in_path = write_file(&dir, "in.yaml", CLASH_INPUT);
        let out_path = dir.path().join("result.yaml");

        let first = run_cli(
            &[
                "convert",
                "--to",
                "clash",
                "-o",
                out_path.to_str().unwrap(),
                &in_path,
            ],
            None,
        );
        assert!(
            first.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&first.stderr)
        );

        #[cfg(unix)]
        set_file_mode(&out_path, 0o640);

        let second = run_cli(
            &[
                "convert",
                "--to",
                "clash",
                "-o",
                out_path.to_str().unwrap(),
                "-",
            ],
            Some(URI_INPUT),
        );
        assert!(
            second.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&second.stderr)
        );

        #[cfg(unix)]
        assert_file_mode(&out_path, 0o640);

        let content = fs::read_to_string(&out_path).unwrap();
        assert!(content.contains("uri-trojan"), "unexpected:\n{content}");
        assert!(
            !content.contains("clash-ss"),
            "old content remained:\n{content}"
        );

        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(
            entries.len(),
            2,
            "unexpected leftover temp files: {entries:?}"
        );
    }

    #[test]
    fn redacts_http_tokens_and_reports_missing_local_files() {
        let dir = TempDir::new().unwrap();
        let missing_path = dir.path().join("does-not-exist.yaml");
        let missing = run_cli(
            &["convert", "--to", "clash", missing_path.to_str().unwrap()],
            None,
        );
        assert!(
            !missing.status.success(),
            "expected failure for missing file"
        );
        let missing_stderr = String::from_utf8(missing.stderr).unwrap();
        assert!(
            missing_stderr.contains("does-not-exist.yaml"),
            "expected missing path in stderr: {missing_stderr}"
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 1024];
            let _ = sock.read(&mut buf).unwrap();
            sock.write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        });

        let secret_url = format!("http://{addr}/sub/private?token=TOP_SECRET_VALUE");
        let http_out = run_cli(&["convert", "--to", "clash", &secret_url], None);
        server.join().unwrap();

        assert!(!http_out.status.success(), "expected failure for HTTP 500");
        let http_stderr = String::from_utf8(http_out.stderr).unwrap();
        assert!(
            http_stderr.contains("500 Internal Server Error"),
            "unexpected stderr: {http_stderr}"
        );
        assert!(
            !http_stderr.contains("TOP_SECRET_VALUE"),
            "token leaked in stderr: {http_stderr}"
        );
        assert!(
            !http_stderr.contains("/sub/private"),
            "path leaked in stderr: {http_stderr}"
        );
    }
}
