// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `syncroh service`: registers `syncroh run` with the operating system, so it starts at login
//! and again after a crash. Nothing else in syncroh does this.
//!
//! The definition (a systemd unit, a launchd plist, a task of the Windows Task Scheduler) carries
//! [`MARKER`]. A definition without it, or behind a link, belongs to someone else, such as Home
//! Manager: `install` and `uninstall` name it and change nothing.

#[cfg(unix)]
mod launchd;
#[cfg(any(windows, test))]
mod logon_task;
#[cfg(unix)]
mod systemd;
#[cfg(windows)]
mod windows;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use anyhow::{Context, Result, bail};
use syncroh_node::config::Config;
use syncroh_node::paths::{NIX_STORE, ShortLived, short_lived};
use syncroh_node::text;

use crate::cli::{PathOptions, ServiceCommand};
use crate::paths::Paths;

/// The comment in every definition `install` writes. Never change it: files with the old text
/// would stop counting as syncroh's. It has no `--`, which XML forbids in a comment.
const MARKER: &str = "Written by `syncroh service install`, which overwrites changes made here.";

/// What an operating system's service manager does for us.
trait Manager {
    /// Where `install` puts the definition.
    fn definition(&self) -> &Path;
    /// The definition that runs `command`, with [`MARKER`] in a comment.
    fn text(&self, command: &[String]) -> Result<String>;
    /// Writes `text` where [`definition`](Self::definition) says.
    fn write(&self, text: &str) -> Result<()> {
        let file = self.definition();
        if let Some(dir) = file.parent() {
            fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        fs::write(file, text).with_context(|| format!("writing {}", file.display()))
    }
    /// Who set the service up. `loaded` is what [`loaded`](Self::loaded) returned.
    fn owner(&self, loaded: Option<&Loaded>) -> Result<Owner> {
        file_owner(self.definition(), loaded)
    }
    /// What the manager knows under syncroh's name; `None` when it knows nothing.
    fn loaded(&self) -> Result<Option<Loaded>>;
    /// Makes the definition just written take effect now and at every login. `was` is what
    /// the manager knew before.
    fn register(&self, was: Option<&Loaded>) -> Result<()>;
    /// Stops the daemon, removes the definition and makes the manager forget it.
    fn unregister(&self) -> Result<()>;
    fn start(&self) -> Result<()>;
    fn stop(&self) -> Result<()>;
    fn restart(&self) -> Result<()>;
}

struct Loaded {
    /// The definition the manager read; `None` when it does not say.
    file: Option<PathBuf>,
    /// The manager's own word for the state.
    state: String,
    /// The daemon's process, when it runs.
    pid: Option<u32>,
    /// It is ours, but set up with other paths, so the daemon looked for here is not its own.
    other_paths: bool,
}

enum Owner {
    Nobody,
    Syncroh,
    /// The definition someone else made.
    Other(PathBuf),
}

pub fn service(options: &PathOptions, paths: &Paths, command: ServiceCommand) -> Result<()> {
    if options.system {
        bail!(
            "`syncroh service` sets up a daemon for your own user; for a system service use the \
             NixOS module (services.syncroh), or a system unit that runs `syncroh --system run`"
        );
    }
    let manager = manager(paths)?;
    let manager = &*manager;
    match command {
        ServiceCommand::Install => install(manager, options, paths),
        ServiceCommand::Uninstall => uninstall(manager),
        ServiceCommand::Start => {
            check_installed(manager)?;
            manager.start()?;
            out!("started");
            Ok(())
        }
        ServiceCommand::Stop => {
            check_installed(manager)?;
            manager.stop()?;
            out!("stopped until your next login or `syncroh service start`");
            Ok(())
        }
        ServiceCommand::Restart => {
            check_installed(manager)?;
            manager.restart()?;
            out!("restarted");
            Ok(())
        }
        ServiceCommand::Status => status(manager),
    }
}

#[cfg(unix)]
fn manager(paths: &Paths) -> Result<Box<dyn Manager>> {
    if cfg!(target_os = "linux") {
        Ok(Box::new(systemd::Systemd::new()?))
    } else if cfg!(target_os = "macos") {
        Ok(Box::new(launchd::Launchd::new(&paths.state_dir)?))
    } else {
        bail!("`syncroh service` is not supported on this platform yet");
    }
}

#[cfg(windows)]
fn manager(paths: &Paths) -> Result<Box<dyn Manager>> {
    Ok(Box::new(windows::LogonTask::new(paths)?))
}

fn install(manager: &dyn Manager, options: &PathOptions, paths: &Paths) -> Result<()> {
    let program = std::env::current_exe().context("finding the syncroh program")?;
    check_program(&program)?;
    // With no usable config the daemon would only fail, again and again.
    Config::load(&paths.config).context(
        "the daemon cannot start with this configuration; `syncroh init` creates one for a new \
         cluster, the README shows one for joining a cluster",
    )?;
    let command = daemon_command(&program, options)?;
    let loaded = manager.loaded()?;
    if let Owner::Other(file) = manager.owner(loaded.as_ref())? {
        bail!(
            "syncroh is already set up as a service by {}; change or remove it there",
            describe(&file)
        );
    }
    let file = manager.definition();
    let text = manager.text(&command)?;
    manager.write(&text)?;
    manager.register(loaded.as_ref()).with_context(|| {
        format!(
            "{} is written, but the service did not start; run `syncroh service install` again \
             once this is fixed, or `syncroh service uninstall`",
            file.display()
        )
    })?;
    out!("syncroh runs in the background now and starts when you log in");
    out!("service file: {}", file.display());
    Ok(())
}

fn uninstall(manager: &dyn Manager) -> Result<()> {
    let loaded = manager.loaded()?;
    check_paths(loaded.as_ref())?;
    match manager.owner(loaded.as_ref())? {
        Owner::Nobody => {
            out!("syncroh is not installed as a service; nothing to remove");
            return Ok(());
        }
        Owner::Other(file) => bail!(
            "`syncroh service install` did not set this service up; it comes from {}; remove it \
             there",
            describe(&file)
        ),
        Owner::Syncroh => manager.unregister()?,
    }
    out!(
        "stopped the daemon and removed {}",
        manager.definition().display()
    );
    out!("your folders, config, keys and state stay");
    Ok(())
}

fn status(manager: &dyn Manager) -> Result<()> {
    let loaded = manager.loaded()?;
    match manager.owner(loaded.as_ref())? {
        Owner::Nobody => out!("installed: no; `syncroh service install` sets it up"),
        Owner::Syncroh => out!(
            "installed: yes, by `syncroh service install` in {}",
            manager.definition().display()
        ),
        Owner::Other(file) => out!("installed: yes, by {}", describe(&file)),
    }
    check_paths(loaded.as_ref())?;
    match loaded {
        Some(Loaded { pid: Some(pid), .. }) => out!("running: yes (pid {pid})"),
        Some(Loaded { state, .. }) => out!("running: no ({state})"),
        None => out!("running: no"),
    }
    Ok(())
}

/// `start`, `stop` and `restart` work on anyone's definition: who set the service up decides
/// whether it exists, the user decides whether it runs.
fn check_installed(manager: &dyn Manager) -> Result<()> {
    let loaded = manager.loaded()?;
    if let Owner::Nobody = manager.owner(loaded.as_ref())? {
        bail!("syncroh is not installed as a service; run `syncroh service install`");
    }
    check_paths(loaded.as_ref())
}

fn check_paths(loaded: Option<&Loaded>) -> Result<()> {
    if loaded.is_some_and(|loaded| loaded.other_paths) {
        bail!(
            "the service was installed with another --state-dir; give this command the same \
             --config, --state-dir and --socket as then"
        );
    }
    Ok(())
}

fn file_owner(definition: &Path, loaded: Option<&Loaded>) -> Result<Owner> {
    match fs::symlink_metadata(definition) {
        Ok(meta) if meta.is_symlink() => Ok(Owner::Other(definition.to_owned())),
        Ok(_) => {
            let text = fs::read(definition)
                .with_context(|| format!("reading {}", definition.display()))?;
            Ok(if String::from_utf8_lossy(&text).contains(MARKER) {
                Owner::Syncroh
            } else {
                Owner::Other(definition.to_owned())
            })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok(match loaded.map(|loaded| loaded.file.as_deref()) {
                None => Owner::Nobody,
                Some(Some(file)) if file != definition => Owner::Other(file.to_owned()),
                // Someone deleted our file, and the manager still runs what it read there.
                Some(_) => Owner::Syncroh,
            })
        }
        Err(error) => Err(error).with_context(|| format!("reading {}", definition.display())),
    }
}

/// Someone else's definition file, and what it leads to.
fn describe(file: &Path) -> String {
    match fs::canonicalize(file) {
        Ok(target) if target.starts_with(NIX_STORE) => format!(
            "Home Manager or NixOS (services.syncroh) in {}",
            file.display()
        ),
        Ok(target) if target != file => {
            format!(
                "another program in {} ({})",
                file.display(),
                target.display()
            )
        }
        _ => format!("another program in {}", file.display()),
    }
}

fn check_program(program: &Path) -> Result<()> {
    match short_lived(program) {
        None => Ok(()),
        Some(ShortLived::NixStore(target)) => bail!(
            "{} is in the Nix store, where garbage collection removes it after an upgrade; use \
             the Home Manager module (services.syncroh.enable = true) instead",
            target.display()
        ),
        Some(ShortLived::Translocated) => {
            bail!("move Syncroh.app to the Applications folder and open it from there first")
        }
    }
}

/// `syncroh run` with the paths the user gave, made absolute because the daemon starts in
/// another directory.
fn daemon_command(program: &Path, options: &PathOptions) -> Result<Vec<String>> {
    let mut command = vec![path_text(program)?, "run".to_owned()];
    for (flag, path) in options.given().flags() {
        command.extend([flag.to_owned(), path_text(path)?]);
    }
    Ok(command)
}

/// `path`, absolute, as text a unit file and a plist can both hold.
fn path_text(path: &Path) -> Result<String> {
    let path = std::path::absolute(path).with_context(|| format!("resolving {path:?}"))?;
    match text::path_text(&path) {
        Some(text) => Ok(text.to_owned()),
        None => bail!(
            "{path:?} cannot be written to a service file: it is not UTF-8 or has control \
             characters"
        ),
    }
}

/// Runs a service manager's tool and returns its stdout.
fn tool(program: &str, args: &[&str]) -> Result<String> {
    let output = tool_output(program, args)?;
    if !output.status.success() {
        bail!(tool_failure(program, args, &output));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn tool_output(program: &str, args: &[&str]) -> Result<Output> {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running `{}`", command_line(program, args)))
}

fn tool_failure(program: &str, args: &[&str], output: &Output) -> String {
    format!(
        "`{}` failed ({}): {}",
        command_line(program, args),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    )
}

/// The command as typed in a shell, for messages.
fn command_line(program: &str, args: &[&str]) -> String {
    let mut line = program.to_owned();
    for arg in args {
        line.push(' ');
        if arg.contains(|c: char| c.is_whitespace() || "'\"\\$`".contains(c)) {
            line.push_str(&format!("'{}'", arg.replace('\'', r"'\''")));
        } else {
            line.push_str(arg);
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_whose_path_will_not_last_is_refused() {
        let error = check_program(Path::new("/nix/store/abc-syncroh-0.1.0/bin/syncroh"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("Home Manager module"), "{error}");
        check_program(Path::new("/x/AppTranslocation/1-2/d/Syncroh.app/syncroh")).unwrap_err();
        check_program(Path::new("/home/a/.local/bin/syncroh")).unwrap();
    }

    #[test]
    fn given_paths_become_absolute_and_unwritable_ones_are_refused() {
        let options = |config: &str| PathOptions {
            config: Some(config.into()),
            state_dir: None,
            socket: None,
            system: false,
        };
        let program = std::env::current_exe().unwrap();
        let command = daemon_command(&program, &options("here.toml")).unwrap();
        let config = std::env::current_dir().unwrap().join("here.toml");
        assert_eq!(
            command,
            [
                program.to_str().unwrap(),
                "run",
                "--config",
                config.to_str().unwrap()
            ]
        );
        daemon_command(&program, &options("two\nlines.toml")).unwrap_err();
    }
}
