//! Command-line argument definitions and option conversion.

use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};
use clash2sing_box_core::options::{
    DomainResolverOptions, GroupSpec, Options, OutboundOptions, SelectorOptions, SingboxVariant,
};

/// Top-level CLI specification for `clash2sing-box`.
#[derive(Debug, Parser)]
#[command(
    name = "clash2sing-box",
    version,
    about = "Clash to sing-box configuration converter"
)]
pub(crate) struct Cli {
    /// Suppress non-error output.
    #[arg(short = 'q', long, global = true, action = ArgAction::SetTrue)]
    pub(crate) quiet: bool,

    /// Enable verbose debug logging.
    #[arg(short = 'v', long, global = true, action = ArgAction::SetTrue)]
    pub(crate) verbose: bool,

    /// Selected subcommand.
    #[command(subcommand)]
    pub(crate) command: Commands,
}

/// Supported CLI subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
    /// Convert Clash and sing-box configurations into one sing-box config.
    Convert(ConvertArgs),
}

/// Target sing-box build variant accepted on the command line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum VariantArg {
    /// Official upstream sing-box.
    #[default]
    Upstream,
    /// Hiddify sing-box fork supporting extra protocols and transports.
    Hiddify,
}

impl From<VariantArg> for SingboxVariant {
    fn from(value: VariantArg) -> Self {
        match value {
            VariantArg::Upstream => Self::Upstream,
            VariantArg::Hiddify => Self::Hiddify,
        }
    }
}

/// Arguments accepted by `clash2sing-box convert`.
#[derive(Debug, Args)]
pub(crate) struct ConvertArgs {
    /// Input files or http(s) URLs.
    #[arg(value_name = "input", required = true)]
    pub(crate) input: Vec<String>,

    /// Output file path (default: stdout).
    #[arg(short = 'o', long, value_name = "STRING", value_parser = parse_non_empty)]
    pub(crate) output: Option<String>,

    /// The name of the domain resolver, required for setting resolver strategy.
    #[arg(long, value_name = "STRING", value_parser = parse_non_empty)]
    pub(crate) outbound_domainresolver_tag: Option<String>,

    /// Path to a MaxMind Country mmdb; appends `|IN-<CC>` for each proxy's entry address.
    #[arg(
        long,
        value_name = "STRING",
        value_parser = parse_non_empty,
        help = "Path to a MaxMind Country mmdb; appends |IN-<CC> for each proxy's entry address"
    )]
    pub(crate) outbound_entry_geo_db: Option<String>,

    /// An extra proxy group as "tag=regex", matched against outbound tags; repeatable.
    #[arg(
        long,
        value_name = "tag=regex",
        action = ArgAction::Append,
        value_parser = GroupSpec::parse
    )]
    pub(crate) outbound_group: Vec<GroupSpec>,

    /// Tag(s) to keep out of every URLTest group, selectable by hand only; repeatable or comma-separated.
    #[arg(
        long,
        value_name = "STRING...",
        action = ArgAction::Append,
        value_delimiter = ',',
        value_parser = parse_non_empty
    )]
    pub(crate) outbound_no_urltest: Vec<String>,

    /// Use the n-th outbound as the default in the selector outbound.
    #[arg(long, value_name = "INTEGER", allow_hyphen_values = true)]
    pub(crate) outbound_selector_default: Option<isize>,

    /// The name(s) of the selector outbound(s); repeatable, or comma-separated.
    #[arg(
        long,
        value_name = "STRING...",
        action = ArgAction::Append,
        value_delimiter = ',',
        value_parser = parse_non_empty
    )]
    pub(crate) outbound_selector_tag: Vec<String>,

    /// Target sing-box variant.
    #[arg(long, value_enum, default_value_t = VariantArg::Upstream)]
    pub(crate) variant: VariantArg,
}

/// Parsed request passed to the `convert` action.
pub(crate) struct ConvertRequest {
    pub(crate) inputs: Vec<String>,
    pub(crate) output: Option<String>,
    pub(crate) entry_geo_db: Option<String>,
    pub(crate) options: Options,
}

impl ConvertArgs {
    /// Converts parsed CLI arguments into a [`ConvertRequest`].
    pub(crate) fn into_request(self) -> ConvertRequest {
        // An empty selector tag list means emit no selector override rather than an empty list.
        let selector_tag =
            (!self.outbound_selector_tag.is_empty()).then_some(self.outbound_selector_tag);
        let options = Options {
            variant: self.variant.into(),
            outbound: Some(OutboundOptions {
                domainresolver: self
                    .outbound_domainresolver_tag
                    .map(|tag| DomainResolverOptions { tag: Some(tag) }),
                group: self.outbound_group,
                no_urltest: self.outbound_no_urltest,
                selector: Some(SelectorOptions {
                    default: self.outbound_selector_default,
                    tag: selector_tag,
                }),
            }),
        };
        ConvertRequest {
            inputs: self.input,
            output: self.output,
            entry_geo_db: self.outbound_entry_geo_db,
            options,
        }
    }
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
    fn merges_repeated_and_comma_separated_selector_tags() {
        for (argv, expected) in [
            (
                vec![
                    "clash2sing-box",
                    "convert",
                    "in.yaml",
                    "--outbound-selector-tag",
                    "a,b",
                ],
                vec!["a", "b"],
            ),
            (
                vec![
                    "clash2sing-box",
                    "convert",
                    "in.yaml",
                    "--outbound-selector-tag",
                    "a",
                    "--outbound-selector-tag",
                    "b",
                ],
                vec!["a", "b"],
            ),
            (
                vec![
                    "clash2sing-box",
                    "convert",
                    "in.yaml",
                    "--outbound-selector-tag",
                    "a,b",
                    "--outbound-selector-tag",
                    "c",
                ],
                vec!["a", "b", "c"],
            ),
        ] {
            let parsed = parse_convert(&argv);
            assert_eq!(parsed.outbound_selector_tag, expected);
        }
    }

    #[test]
    fn does_not_split_outbound_group_on_commas() {
        let parsed = parse_convert(&[
            "clash2sing-box",
            "convert",
            "in.yaml",
            "--outbound-group",
            "ai=GPT{1,3}(?=⁺)",
        ]);
        assert_eq!(parsed.outbound_group.len(), 1);
        assert_eq!(parsed.outbound_group[0].tag, "ai");
        assert_eq!(parsed.outbound_group[0].matcher.as_str(), "GPT{1,3}(?=⁺)");
    }

    #[test]
    fn rejects_empty_selector_tag_segment() {
        let err = Cli::try_parse_from([
            "clash2sing-box",
            "convert",
            "in.yaml",
            "--outbound-selector-tag",
            "a,,b",
        ])
        .unwrap_err();
        assert!(
            err.to_string().contains("expected a non-empty string"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn accepts_negative_selector_default() {
        let parsed = parse_convert(&[
            "clash2sing-box",
            "convert",
            "in.yaml",
            "--outbound-selector-default",
            "-1",
        ]);
        assert_eq!(parsed.outbound_selector_default, Some(-1));
    }

    #[test]
    fn unpassed_selector_tags_become_none_in_options() {
        let parsed = parse_convert(&["clash2sing-box", "convert", "in.yaml"]);
        let request = parsed.into_request();
        assert_eq!(
            request.options.outbound.unwrap().selector.unwrap().tag,
            None
        );
    }
}
