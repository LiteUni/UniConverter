//! Command-line argument definitions and request validation.

use std::path::Path;

use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};
use uniconverter_core::{EmitOptions, Format};

use crate::input;

/// Top-level CLI specification for `uniconverter`.
#[derive(Debug, Parser)]
#[command(
    name = "uniconverter",
    version,
    about = "Universal proxy outbound configuration transpiler"
)]
pub(crate) struct Cli {
    /// Suppress non-error warnings on stderr.
    #[arg(short = 'q', long, global = true, action = ArgAction::SetTrue)]
    pub(crate) quiet: bool,

    /// Selected subcommand.
    #[command(subcommand)]
    pub(crate) command: Commands,
}

/// Supported CLI subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
    /// Convert proxy outbound configurations between supported dialects.
    Convert(ConvertArgs),
}

/// Input dialect accepted by `--from`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum InputFormatArg {
    /// Detect each input source's dialect independently.
    #[default]
    #[value(name = "auto")]
    Auto,
    /// Clash / mihomo YAML or JSON proxy list.
    #[value(name = "clash")]
    Clash,
    /// Upstream sing-box JSON configuration.
    #[value(name = "sing-box")]
    SingBox,
    /// Hiddify sing-box fork JSON configuration.
    #[value(name = "hiddify")]
    Hiddify,
    /// Xray-core JSON outbound configuration.
    #[value(name = "xray")]
    Xray,
    /// V2Fly / V2Ray JSON outbound configuration.
    #[value(name = "v2fly")]
    V2Fly,
    /// Line-delimited proxy share URIs or Base64 subscription.
    #[value(name = "uri")]
    Uri,
}

impl InputFormatArg {
    const fn into_format(self) -> Option<Format> {
        match self {
            Self::Auto => None,
            Self::Clash => Some(Format::Clash),
            Self::SingBox => Some(Format::SingBox),
            Self::Hiddify => Some(Format::Hiddify),
            Self::Xray => Some(Format::Xray),
            Self::V2Fly => Some(Format::V2Fly),
            Self::Uri => Some(Format::Uri),
        }
    }
}

/// Target dialect accepted by `--to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum FormatArg {
    /// Clash / mihomo YAML (or JSON with `--json` or a `.json` output path).
    #[value(name = "clash")]
    Clash,
    /// Upstream sing-box JSON configuration.
    #[value(name = "sing-box")]
    SingBox,
    /// Hiddify sing-box fork JSON configuration.
    #[value(name = "hiddify")]
    Hiddify,
    /// Xray-core JSON outbound configuration.
    #[value(name = "xray")]
    Xray,
    /// V2Fly / V2Ray JSON outbound configuration.
    #[value(name = "v2fly")]
    V2Fly,
    /// Line-delimited proxy share URIs (or Base64 with `--base64`).
    #[value(name = "uri")]
    Uri,
}

impl From<FormatArg> for Format {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::Clash => Self::Clash,
            FormatArg::SingBox => Self::SingBox,
            FormatArg::Hiddify => Self::Hiddify,
            FormatArg::Xray => Self::Xray,
            FormatArg::V2Fly => Self::V2Fly,
            FormatArg::Uri => Self::Uri,
        }
    }
}

/// Arguments accepted by `uniconverter convert`.
#[derive(Debug, Args)]
pub(crate) struct ConvertArgs {
    /// Input files, http(s) URLs, or `-` for stdin (at most once).
    #[arg(value_name = "INPUT", required = true)]
    pub(crate) input: Vec<String>,

    /// Source dialect applied independently to each input.
    #[arg(short = 'f', long, value_enum, default_value_t = InputFormatArg::Auto)]
    pub(crate) from: InputFormatArg,

    /// Target dialect.
    #[arg(short = 't', long, value_enum)]
    pub(crate) to: FormatArg,

    /// Output file path (default: stdout).
    #[arg(short = 'o', long, value_name = "PATH", value_parser = parse_non_empty)]
    pub(crate) output: Option<String>,

    /// Emit JSON instead of YAML when `--to clash` (auto-enabled for `.json` output paths).
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) json: bool,

    /// Encode URI list output as a single Base64 payload when `--to uri`.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) base64: bool,

    /// DNS resolver tag attached when emitting `domain_resolver` strategies.
    #[arg(long, value_name = "TAG", value_parser = parse_non_empty)]
    pub(crate) domain_resolver_tag: Option<String>,

    /// Path to a MaxMind Country mmdb; appends `|IN-<CC>` for each node's entry address.
    #[arg(
        long,
        value_name = "PATH",
        value_parser = parse_non_empty,
        help = "Path to a MaxMind Country mmdb; appends |IN-<CC> for each node's entry address"
    )]
    pub(crate) entry_geo_db: Option<String>,
}

/// Validated conversion request passed to [`crate::action::convert_action`].
pub(crate) struct ConvertRequest {
    pub(crate) inputs: Vec<String>,
    pub(crate) input_format: Option<Format>,
    pub(crate) target_format: Format,
    pub(crate) output: Option<String>,
    pub(crate) entry_geo_db: Option<String>,
    pub(crate) emit_options: EmitOptions,
}

impl ConvertArgs {
    /// Validates cross-argument constraints and builds a [`ConvertRequest`].
    pub(crate) fn into_request(self) -> Result<ConvertRequest, &'static str> {
        let stdin_count = self
            .input
            .iter()
            .filter(|source| source.as_str() == input::STDIN_SOURCE)
            .count();
        if stdin_count > 1 {
            return Err("stdin (\"-\") may only be specified once");
        }

        let target_format: Format = self.to.into();
        let clash_json = target_format == Format::Clash
            && (self.json || has_json_extension(self.output.as_deref()));
        let uri_base64 = target_format == Format::Uri && self.base64;

        Ok(ConvertRequest {
            inputs: self.input,
            input_format: self.from.into_format(),
            target_format,
            output: self.output,
            entry_geo_db: self.entry_geo_db,
            emit_options: EmitOptions {
                domain_resolver_tag: self.domain_resolver_tag,
                clash_json,
                uri_base64,
            },
        })
    }
}

fn has_json_extension(path: Option<&str>) -> bool {
    path.and_then(|value| Path::new(value).extension())
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

fn parse_non_empty(value: &str) -> Result<String, &'static str> {
    if value.is_empty() {
        return Err("expected a non-empty string");
    }
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_convert(args: &[&str]) -> ConvertArgs {
        let cli = Cli::try_parse_from(args).unwrap();
        let Commands::Convert(convert) = cli.command;
        convert
    }

    #[test]
    fn parses_all_input_and_output_dialect_names() {
        for (name, expected) in [
            ("clash", Format::Clash),
            ("sing-box", Format::SingBox),
            ("hiddify", Format::Hiddify),
            ("xray", Format::Xray),
            ("v2fly", Format::V2Fly),
            ("uri", Format::Uri),
        ] {
            let parsed = parse_convert(&["uniconverter", "convert", "-f", name, "-t", name, "in"]);
            let req = parsed.into_request().unwrap();
            assert_eq!(req.input_format, Some(expected));
            assert_eq!(req.target_format, expected);
        }

        let auto = parse_convert(&["uniconverter", "convert", "--to", "clash", "-"])
            .into_request()
            .unwrap();
        assert_eq!(auto.input_format, None);
        assert_eq!(auto.inputs, vec!["-"]);
    }

    #[test]
    fn enables_clash_json_from_flag_or_case_insensitive_extension() {
        for args in [
            vec!["uniconverter", "convert", "--to", "clash", "--json", "in"],
            vec![
                "uniconverter",
                "convert",
                "--to",
                "clash",
                "-o",
                "out.json",
                "in",
            ],
            vec![
                "uniconverter",
                "convert",
                "--to",
                "clash",
                "-o",
                "dir/OUT.JSON",
                "in",
            ],
        ] {
            let req = parse_convert(&args).into_request().unwrap();
            assert!(req.emit_options.clash_json, "args={args:?}");
        }

        let yaml_req = parse_convert(&[
            "uniconverter",
            "convert",
            "--to",
            "clash",
            "-o",
            "out.yaml",
            "in",
        ])
        .into_request()
        .unwrap();
        assert!(!yaml_req.emit_options.clash_json);

        let singbox_json = parse_convert(&[
            "uniconverter",
            "convert",
            "--to",
            "sing-box",
            "--json",
            "-o",
            "out.json",
            "in",
        ])
        .into_request()
        .unwrap();
        assert!(!singbox_json.emit_options.clash_json);
    }

    #[test]
    fn scopes_base64_flag_to_uri_target_and_forwards_options() {
        let uri_req = parse_convert(&[
            "uniconverter",
            "convert",
            "--to",
            "uri",
            "--base64",
            "--domain-resolver-tag",
            "dns-local",
            "--entry-geo-db",
            "Country.mmdb",
            "a.yaml",
            "b.json",
        ])
        .into_request()
        .unwrap();
        assert!(uri_req.emit_options.uri_base64);
        assert_eq!(
            uri_req.emit_options.domain_resolver_tag.as_deref(),
            Some("dns-local")
        );
        assert_eq!(uri_req.entry_geo_db.as_deref(), Some("Country.mmdb"));
        assert_eq!(uri_req.inputs, vec!["a.yaml", "b.json"]);

        let clash_req =
            parse_convert(&["uniconverter", "convert", "--to", "clash", "--base64", "in"])
                .into_request()
                .unwrap();
        assert!(!clash_req.emit_options.uri_base64);
    }

    #[test]
    fn rejects_duplicate_stdin_legacy_flags_and_empty_values() {
        let dup_stdin = parse_convert(&["uniconverter", "convert", "--to", "clash", "-", "-"]);
        assert_eq!(
            dup_stdin.into_request().err(),
            Some("stdin (\"-\") may only be specified once")
        );

        let missing_to = Cli::try_parse_from(["uniconverter", "convert", "in"]).unwrap_err();
        assert!(
            missing_to.to_string().contains("--to"),
            "unexpected error: {missing_to}"
        );
        for flag in ["-o", "--domain-resolver-tag", "--entry-geo-db"] {
            let err =
                Cli::try_parse_from(["uniconverter", "convert", "--to", "clash", flag, "", "in"])
                    .unwrap_err();
            assert!(
                err.to_string().contains("expected a non-empty string"),
                "flag={flag}: {err}"
            );
        }

        for legacy in [
            "--variant",
            "--outbound-group",
            "--outbound-selector-tag",
            "--outbound-selector-default",
            "--outbound-no-urltest",
        ] {
            let err = Cli::try_parse_from([
                "uniconverter",
                "convert",
                "--to",
                "sing-box",
                legacy,
                "x",
                "in",
            ])
            .unwrap_err();
            assert!(
                err.to_string().contains(legacy),
                "expected rejection for legacy flag {legacy}: {err}"
            );
        }
    }
}
