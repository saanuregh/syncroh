// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `syncroh` command: the daemon and the CLI that talks to it. A library only so that
//! `syncroh` and, on Windows, `syncroh-background` are the same program.

/// `println!` that ends the process quietly when stdout is a closed pipe, as with
/// `syncroh trash list docs | head`, instead of panicking.
macro_rules! out {
    ($($arg:tt)*) => {
        $crate::print_line(format_args!($($arg)*))
    };
}

mod cli;
mod client;
mod cluster;
mod commands;
mod daemon;
mod folder;
mod init;
mod invite;
mod paths;
mod proposals;
mod root;
mod service;
mod spec_dir;
mod status;
mod system;
mod words;

use std::io::Write;
use std::process::ExitCode;

use clap::Parser;

use cli::{Cli, Command};
use paths::Paths;

/// Runs the command line of this process.
pub fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let paths = Paths::resolve(&cli.paths)?;
    match cli.command {
        Command::Init {
            words_file,
            name,
            cluster_name,
        } => init::init(
            &paths,
            words_file.as_deref(),
            name.as_deref(),
            &cluster_name,
        ),
        Command::Run { log_dir } => daemon::run(&paths, log_dir.as_deref()),
        Command::Service(command) => service::service(&cli.paths, &paths, command),
        Command::Status { verbose, watch } => status::status(&paths, verbose, watch),
        Command::Sync => commands::sync(&paths),
        Command::Pause => commands::set_paused(&paths, true),
        Command::Unpause => commands::set_paused(&paths, false),
        Command::Ui { print } => commands::ui(&paths, print),
        Command::Device(command) => commands::device(&paths, command),
        Command::Folder(command) => folder::folder(&paths, command),
        Command::Cluster(command) => cluster::cluster(&paths, command),
        Command::Admin(command) => commands::admin(&paths, command),
        Command::Root(command) => root::root(&paths, command),
        Command::Config(command) => cluster::config(&paths, command),
        Command::Conflict(command) => commands::conflict(&paths, command),
        Command::Trash(command) => commands::trash(&paths, command),
        Command::Store(command) => commands::store(&paths, command),
    }
}

/// Asks `question` on the terminal and fails with `not_done` unless the answer is yes; without
/// a terminal it fails, naming `flag`, which answers it in advance.
fn confirm(question: &str, not_done: &str, flag: &str) -> anyhow::Result<()> {
    use std::io::{BufRead, IsTerminal};
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("{not_done}: confirm in a terminal, or pass {flag}");
    }
    eprint!("{question} [y/N] ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    if !matches!(answer.trim().to_lowercase().as_str(), "y" | "yes") {
        anyhow::bail!("{not_done}");
    }
    Ok(())
}

fn print_line(line: std::fmt::Arguments<'_>) {
    let mut stdout = std::io::stdout().lock();
    if let Err(error) = writeln!(stdout, "{line}") {
        if error.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        panic!("writing to stdout: {error}");
    }
}
