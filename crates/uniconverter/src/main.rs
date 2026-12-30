//! Command-line interface for UniConverter.

#![expect(
    clippy::multiple_crate_versions,
    reason = "transitive dependencies of reqwest, clap, and tokio pull multiple major versions"
)]

mod action;
mod command;
mod input;

use std::io::{self, Write};
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};

use crate::command::{Cli, Commands};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Convert(args) => {
            let request = match args.into_request() {
                Ok(request) => request,
                Err(message) => {
                    Cli::command()
                        .error(ErrorKind::ArgumentConflict, message)
                        .exit();
                }
            };
            action::convert_action(request, cli.quiet).await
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
