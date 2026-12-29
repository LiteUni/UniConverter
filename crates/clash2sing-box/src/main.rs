//! Command-line interface for converting Clash configurations into sing-box configs.

#![expect(
    clippy::multiple_crate_versions,
    reason = "transitive dependencies of reqwest, clap, and tokio pull multiple major versions"
)]

mod action;
mod command;
mod input;

use std::io::{self, Write};
use std::process::ExitCode;

use clap::Parser;

use crate::command::{Cli, Commands};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Convert(args) => {
            let request = args.into_request();
            action::convert_action(
                request.inputs,
                request.output,
                request.entry_geo_db,
                request.options,
                cli.quiet,
            )
            .await
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            drop(writeln!(io::stderr().lock(), "{err}"));
            ExitCode::from(1)
        }
    }
}
