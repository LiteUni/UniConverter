//! Integration tests for CLI argument parsing, error messages, and exit codes.

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::{Command, Output};

    use serde_json::Value;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const FIXTURE_CLASH_YAML: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../clash2sing-box-core/tests/fixtures/clash.yaml"
    );

    fn run_cli(args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_clash2sing-box"))
            .args(args)
            .output()
            .expect("run clash2sing-box binary")
    }

    fn make_clash_input() -> (TempDir, String) {
        let dir = TempDir::new().expect("create temp dir");
        let path = dir.path().join("clash.yaml");
        fs::write(
        &path,
        "proxies:\n  - name: test-ss\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-256-gcm\n    password: testpassword\n",
    )
    .expect("write fixture");
        let path_str = path.to_string_lossy().into_owned();
        (dir, path_str)
    }

    #[test]
    fn prints_help_and_version_with_exit_zero() {
        let help = run_cli(&["convert", "--help"]);
        assert_eq!(help.status.code(), Some(0), "convert --help failed");
        let help_text = String::from_utf8_lossy(&help.stdout);
        assert!(
            help_text.contains("--outbound-selector-tag"),
            "missing selector tag flag in help: {help_text}"
        );
        assert!(
            help_text.contains("--variant"),
            "missing variant flag in help: {help_text}"
        );

        let version = run_cli(&["--version"]);
        assert_eq!(version.status.code(), Some(0), "--version failed");
        assert!(
            String::from_utf8_lossy(&version.stdout).contains("clash2sing-box"),
            "missing binary name in --version"
        );
    }

    fn tags_of(json_text: &str) -> Vec<String> {
        let config: Value = serde_json::from_str(json_text).expect("parse JSON stdout");
        config["outbounds"]
            .as_array()
            .expect("outbounds array")
            .iter()
            .map(|entry| entry["tag"].as_str().expect("string tag").to_owned())
            .collect()
    }

    #[test]
    fn converts_clash_file_to_stdout_and_supports_selector_flags() {
        let (_dir, input) = make_clash_input();

        let output = run_cli(&["convert", &input]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
        assert_eq!(
            tags_of(&String::from_utf8_lossy(&output.stdout)),
            vec!["proxy", "urltest-proxy", "test-ss"]
        );

        for (flags, expected) in [
            (vec!["--outbound-selector-tag", "a,b"], vec!["a", "b"]),
            (
                vec![
                    "--outbound-selector-tag",
                    "a",
                    "--outbound-selector-tag",
                    "b",
                ],
                vec!["a", "b"],
            ),
            (
                vec![
                    "--outbound-selector-tag",
                    "a,b",
                    "--outbound-selector-tag",
                    "c",
                ],
                vec!["a", "b", "c"],
            ),
        ] {
            let mut argv = vec!["convert", input.as_str()];
            argv.extend(flags);
            let out = run_cli(&argv);
            assert_eq!(out.status.code(), Some(0));
            let tags = tags_of(&String::from_utf8_lossy(&out.stdout));
            assert_eq!(&tags[..expected.len()], expected.as_slice());
        }
    }

    #[test]
    fn writes_output_file_and_handles_dev_null() {
        let (dir, input) = make_clash_input();
        let output_path = dir.path().join("sing-box.json");
        let output_str = output_path.to_string_lossy().into_owned();

        let file_out = run_cli(&["convert", &input, "-o", &output_str]);
        assert_eq!(
            file_out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&file_out.stderr)
        );
        let written: Value =
            serde_json::from_str(&fs::read_to_string(&output_path).unwrap()).unwrap();
        assert!(written.get("outbounds").is_some());

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt as _, symlink};

            let null_out = run_cli(&["convert", &input, "-o", "/dev/null"]);
            assert_eq!(
                null_out.status.code(),
                Some(0),
                "stderr: {}",
                String::from_utf8_lossy(&null_out.stderr)
            );

            fs::set_permissions(&output_path, fs::Permissions::from_mode(0o644)).unwrap();
            let mode_out = run_cli(&["convert", &input, "-o", &output_str]);
            assert_eq!(mode_out.status.code(), Some(0));
            let mode = fs::metadata(&output_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644, "expected existing file permissions preserved");

            let target = dir.path().join("real-target.json");
            fs::write(&target, "{}").unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
            let link = dir.path().join("link.json");
            symlink(&target, &link).unwrap();
            let link_str = link.to_string_lossy().into_owned();
            let link_out = run_cli(&["convert", &input, "-o", &link_str]);
            assert_eq!(link_out.status.code(), Some(0));
            assert!(
                fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "expected symlink to stay a symlink"
            );
            let linked_val: Value =
                serde_json::from_str(&fs::read_to_string(&target).unwrap()).unwrap();
            assert!(linked_val.get("outbounds").is_some());
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }
    }

    #[test]
    fn prints_conversion_warnings_to_stderr_unless_quiet_and_keeps_converting() {
        let dir = TempDir::new().expect("create temp dir");
        let path = dir.path().join("mixed.yaml");
        fs::write(
            &path,
            "proxies:\n  - name: bad-hy\n    type: hysteria\n    server: 1.2.3.4\n    port: 443\n    protocol: faketcp\n    up: \"100\"\n    down: \"200\"\n  - name: test-ss\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-256-gcm\n    password: testpassword\n",
        )
        .unwrap();
        let path_str = path.to_string_lossy().into_owned();

        let warned = run_cli(&["convert", &path_str]);
        assert_eq!(warned.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&warned.stderr);
        assert!(
            stderr.contains("does not support the Hysteria protocol \"faketcp\""),
            "stderr: {stderr}"
        );
        assert!(tags_of(&String::from_utf8_lossy(&warned.stdout)).contains(&"test-ss".to_owned()));

        let quiet = run_cli(&["-q", "convert", &path_str]);
        assert_eq!(quiet.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&quiet.stderr), "");
    }

    #[test]
    fn converts_hiddify_mieru_only_with_variant_hiddify() {
        let dir = TempDir::new().expect("create temp dir");
        let path = dir.path().join("hiddify.yaml");
        fs::write(
            &path,
            "proxies:\n  - name: test-mieru\n    type: mieru\n    server: 1.2.3.4\n    port: 8443\n    transport: TCP\n    username: alice\n    password: secret\n  - name: test-ss\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-256-gcm\n    password: testpassword\n",
        )
        .unwrap();
        let path_str = path.to_string_lossy().into_owned();

        let default_out = run_cli(&["convert", &path_str]);
        assert_eq!(default_out.status.code(), Some(0));
        assert!(
            String::from_utf8_lossy(&default_out.stderr).contains("Skipping proxy \"test-mieru\"")
        );
        assert!(
            !tags_of(&String::from_utf8_lossy(&default_out.stdout))
                .contains(&"test-mieru".to_owned())
        );

        let hiddify_out = run_cli(&["convert", &path_str, "--variant", "hiddify"]);
        assert_eq!(hiddify_out.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&hiddify_out.stderr), "");
        assert!(
            tags_of(&String::from_utf8_lossy(&hiddify_out.stdout))
                .contains(&"test-mieru".to_owned())
        );
    }

    #[test]
    fn parses_outbound_no_urltest_comma_and_repeated_flags() {
        for flags in [
            vec!["--outbound-no-urltest", "test-ss,missing"],
            vec![
                "--outbound-no-urltest",
                "test-ss",
                "--outbound-no-urltest",
                "missing",
            ],
        ] {
            let mut argv = vec!["convert", FIXTURE_CLASH_YAML];
            argv.extend(flags);
            let output = run_cli(&argv);
            assert_eq!(output.status.code(), Some(0));
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("No outbound named \"missing\""),
                "stderr: {stderr}"
            );
            let config: Value = serde_json::from_slice(&output.stdout).unwrap();
            let outbounds = config["outbounds"].as_array().unwrap();
            let proxy = outbounds.iter().find(|o| o["tag"] == "proxy").unwrap();
            let urltest = outbounds
                .iter()
                .find(|o| o["tag"] == "urltest-proxy")
                .unwrap();
            assert!(
                proxy["outbounds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|tag| tag == "test-ss")
            );
            assert_eq!(urltest["outbounds"], serde_json::json!(["test-vmess"]));
        }
    }

    #[test]
    fn fails_on_missing_entry_geo_db() {
        let (dir, input) = make_clash_input();
        let missing_db = dir.path().join("missing.mmdb");
        let missing_str = missing_db.to_string_lossy().into_owned();
        let output = run_cli(&["convert", &input, "--outbound-entry-geo-db", &missing_str]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
        assert!(
            stderr.contains("failed to open MaxMind Country database"),
            "stderr: {stderr}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fetches_http_input_with_clash_user_agent_and_fails_on_non_2xx() {
        const GZIP_CLASH: &[u8] = &[
            31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 21, 138, 75, 10, 195, 48, 12, 5, 247, 57, 197, 59,
            128, 109, 72, 220, 22, 163, 219, 152, 84, 164, 89, 184, 22, 146, 201, 151, 222, 189,
            201, 110, 134, 25, 209, 186, 205, 108, 212, 1, 30, 231, 55, 23, 38, 76, 135, 55, 115,
            104, 187, 92, 114, 147, 177, 46, 172, 132, 62, 12, 33, 134, 135, 131, 84, 109, 132, 20,
            83, 114, 24, 103, 249, 220, 49, 179, 249, 225, 249, 242, 211, 88, 174, 33, 155, 173,
            85, 223, 4, 89, 127, 221, 31, 130, 213, 212, 250, 101, 0, 0, 0,
        ];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = "proxies:\n  - name: http-ss\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-256-gcm\n    password: testpassword\n";
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            assert!(
                req.contains("user-agent: clashmeta"),
                "expected ClashMeta UA in request: {req}"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            let (mut sock, _) = listener.accept().await.unwrap();
            assert!(sock.read(&mut buf).await.unwrap() > 0, "expected request");
            sock.write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();

            let (mut sock, _) = listener.accept().await.unwrap();
            assert!(sock.read(&mut buf).await.unwrap() > 0, "expected request");
            let gz_head = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                GZIP_CLASH.len()
            );
            sock.write_all(gz_head.as_bytes()).await.unwrap();
            sock.write_all(GZIP_CLASH).await.unwrap();
        });

        let ok_url = format!("http://{addr}/sub?token=secret-token");
        let ok_out = tokio::task::spawn_blocking(move || run_cli(&["convert", &ok_url]))
            .await
            .unwrap();
        assert_eq!(
            ok_out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&ok_out.stderr)
        );
        assert_eq!(
            tags_of(&String::from_utf8_lossy(&ok_out.stdout)),
            vec!["proxy", "urltest-proxy", "http-ss"]
        );

        let err_url = format!("http://{addr}/sub?token=secret-token");
        let err_out = tokio::task::spawn_blocking(move || run_cli(&["convert", &err_url]))
            .await
            .unwrap();
        let err_stderr = String::from_utf8_lossy(&err_out.stderr);
        assert_eq!(err_out.status.code(), Some(1), "stderr: {err_stderr}");
        assert!(
            err_stderr.contains("502 Bad Gateway"),
            "stderr: {err_stderr}"
        );
        assert!(
            !err_stderr.contains("secret-token"),
            "leaked token: {err_stderr}"
        );

        let gz_url = format!("http://{addr}/gz.yaml");
        let gz_out = tokio::task::spawn_blocking(move || run_cli(&["convert", &gz_url]))
            .await
            .unwrap();
        assert_eq!(
            gz_out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&gz_out.stderr)
        );
        assert_eq!(
            tags_of(&String::from_utf8_lossy(&gz_out.stdout)),
            vec!["proxy", "urltest-proxy", "gz-ss"]
        );

        server.await.unwrap();
    }

    #[test]
    fn reports_missing_input_file_and_exits_one() {
        let dir = TempDir::new().expect("create temp dir");
        let missing = dir.path().join("nope.yaml");
        let missing_str = missing.to_string_lossy().into_owned();

        let output = run_cli(&["convert", &missing_str]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
        assert!(stderr.contains(&missing_str), "stderr: {stderr}");
        assert!(
            stderr.contains("No such file or directory") || stderr.contains("os error 2"),
            "stderr: {stderr}"
        );
    }

    #[test]
    fn rejects_non_numeric_selector_default() {
        let (_dir, input) = make_clash_input();
        let output = run_cli(&["convert", &input, "--outbound-selector-default", "abc"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "stderr: {stderr}");
        assert!(
            stderr.contains("invalid value 'abc' for '--outbound-selector-default"),
            "stderr: {stderr}"
        );
    }

    #[test]
    fn rejects_unknown_flag() {
        let (_dir, input) = make_clash_input();
        let output = run_cli(&["convert", &input, "--outbund-selector-tag", "proxy"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "stderr: {stderr}");
        assert!(
            stderr.contains("--outbund-selector-tag"),
            "stderr: {stderr}"
        );
    }

    #[test]
    fn rejects_valueless_flags() {
        let (_dir, input) = make_clash_input();
        for flag in [
            "--outbound-selector-default",
            "--outbound-domainresolver-tag",
            "--output",
        ] {
            let output = run_cli(&["convert", &input, flag]);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "flag {flag}: {stderr}");
            assert!(stderr.contains(flag), "flag {flag}: {stderr}");
        }
    }

    #[test]
    fn rejects_empty_output_and_empty_selector_tag_segment() {
        let empty_output = run_cli(&["convert", "input.yaml", "--output", ""]);
        let stderr = String::from_utf8_lossy(&empty_output.stderr);
        assert_eq!(empty_output.status.code(), Some(2), "stderr: {stderr}");
        assert!(
            stderr.contains("expected a non-empty string"),
            "stderr: {stderr}"
        );

        let empty_tag = run_cli(&["convert", "input.yaml", "--outbound-selector-tag", "a,,b"]);
        let stderr = String::from_utf8_lossy(&empty_tag.stderr);
        assert_eq!(empty_tag.status.code(), Some(2), "stderr: {stderr}");
        assert!(
            stderr.contains("expected a non-empty string"),
            "stderr: {stderr}"
        );
    }

    #[test]
    fn suggests_closest_subcommand_for_typo() {
        let output = run_cli(&["convrt"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "stderr: {stderr}");
        assert!(stderr.contains("'convert'"), "stderr: {stderr}");
    }

    #[test]
    fn rejects_unknown_variant_value() {
        let (_dir, input) = make_clash_input();
        let output = run_cli(&["convert", &input, "--variant", "unknown"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "stderr: {stderr}");
        assert!(stderr.contains("--variant"), "stderr: {stderr}");
    }

    #[test]
    fn rejects_invalid_outbound_group_specs() {
        for bad in ["hk", "=HK", "hk=", "hk=[unterminated"] {
            let output = run_cli(&["convert", "input.yaml", "--outbound-group", bad]);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "bad={bad}: {stderr}");
        }
    }

    #[test]
    fn accepts_global_quiet_and_verbose_flags() {
        let help_q = run_cli(&["-q", "convert", "--help"]);
        assert_eq!(help_q.status.code(), Some(0), "-q failed");
        let help_v = run_cli(&["convert", "-v", "--help"]);
        assert_eq!(help_v.status.code(), Some(0), "-v failed");
    }

    #[test]
    fn rejects_non_object_and_malformed_input_with_exit_one() {
        let dir = TempDir::new().expect("create temp dir");

        let bad_path = dir.path().join("bad.yaml");
        fs::write(&bad_path, "proxies: [unclosed").expect("write bad.yaml");
        let bad_str = bad_path.to_string_lossy().into_owned();
        let bad = run_cli(&["convert", &bad_str]);
        let bad_err = String::from_utf8_lossy(&bad.stderr);
        assert_eq!(bad.status.code(), Some(1), "stderr: {bad_err}");
        assert!(
            bad_err.contains(&format!("Could not parse {bad_str} as JSON or YAML")),
            "stderr: {bad_err}"
        );

        let list_path = dir.path().join("list.json");
        fs::write(&list_path, "[1, 2, 3]").expect("write list.json");
        let list_str = list_path.to_string_lossy().into_owned();
        let list = run_cli(&["convert", &list_str]);
        let list_err = String::from_utf8_lossy(&list.stderr);
        assert_eq!(list.status.code(), Some(1), "stderr: {list_err}");
        assert!(
            list_err.contains(&format!(
                "{list_str} does not contain a configuration object"
            )),
            "stderr: {list_err}"
        );
    }
}
