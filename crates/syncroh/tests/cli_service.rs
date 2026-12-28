// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Behaviour tests of `syncroh service` and `syncroh run --log-dir`.
//!
//! No test reaches the service manager of the user running it: `HOME` and the XDG directories
//! are in a tempdir, and `PATH` holds nothing but fake tools that record their arguments. The
//! real systemd is covered by the VM test `nix/vm-service.nix`. Windows finds its own `schtasks`
//! before any fake one, so its test uses the real one, and only when asked to.

mod cli_support;

use std::fs;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;
use std::process::Stdio;

use cli_support::*;

/// Prints the file named by the test for a query, fails when the file `fail` exists, and
/// records every call. It uses shell builtins only, as `PATH` holds nothing else.
#[cfg(unix)]
const FAKE_TOOL: &str = r#"#!/bin/sh
here=${0%/*}
echo "$*" >> "$here/calls"
for word in "$@"; do
  if [ "$word" = show ] || [ "$word" = print ]; then
    if [ ! -e "$here/loaded" ]; then
      echo 'Could not find service "it" in domain for user gui: 501' >&2
      exit 113
    fi
    while IFS= read -r line; do echo "$line"; done < "$here/loaded"
    exit 0
  fi
done
if [ -e "$here/fail" ]; then
  echo "the tool says no" >&2
  exit 5
fi
"#;

/// A device whose `syncroh service` calls the fake tools.
#[cfg(unix)]
struct Host {
    device: Device,
}

#[cfg(unix)]
impl Host {
    fn new() -> Host {
        let device = Device::new("a");
        device.write_config(None, &[], None);
        fs::create_dir(device.path("bin")).unwrap();
        let host = Host { device };
        host.add_tool("systemctl", FAKE_TOOL);
        host.add_tool("launchctl", FAKE_TOOL);
        host.add_tool("id", "#!/bin/sh\necho 501\n");
        host
    }

    /// `install` writes the executable, so this process never holds it open for writing: a
    /// child forked by another test thread at that moment would make running it fail with
    /// "text file busy".
    fn add_tool(&self, name: &str, script: &str) {
        let source = self.device.path("tool.sh");
        fs::write(&source, script).unwrap();
        let status = Command::new("install")
            .args(["-m", "755"])
            .arg(&source)
            .arg(self.device.path("bin").join(name))
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// Runs `syncroh service <verb>`; returns whether it succeeded, and its output.
    fn service(&self, verb: &str) -> (bool, String) {
        let output = self
            .device
            .command(&["service", verb])
            .env("PATH", self.device.path("bin"))
            .output()
            .unwrap();
        let text =
            String::from_utf8(output.stdout).unwrap() + &String::from_utf8(output.stderr).unwrap();
        (output.status.success(), text)
    }

    fn ok(&self, verb: &str) -> String {
        let (success, text) = self.service(verb);
        assert!(success, "service {verb} failed:\n{text}");
        text
    }

    fn fails(&self, verb: &str) -> String {
        let (success, text) = self.service(verb);
        assert!(!success, "service {verb} succeeded:\n{text}");
        text
    }

    /// What the service manager says about the service from now on.
    fn loaded(&self, text: &str) {
        fs::write(self.device.path("bin/loaded"), text).unwrap();
    }

    /// The tools' calls since the last look, without the queries.
    fn calls(&self) -> Vec<String> {
        let path = self.device.path("bin/calls");
        let text = fs::read_to_string(&path).unwrap_or_default();
        let _ = fs::remove_file(path);
        text.lines()
            .filter(|line| !line.contains("show") && !line.starts_with("print"))
            .map(str::to_owned)
            .collect()
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    const NOT_FOUND: &str = "LoadState=not-found\nActiveState=inactive\nFragmentPath=\nMainPID=0\n";

    fn unit(host: &Host) -> PathBuf {
        host.device.path("home/config/systemd/user/syncroh.service")
    }

    fn running(host: &Host) {
        host.loaded(&format!(
            "LoadState=loaded\nActiveState=active\nFragmentPath={}\nMainPID=42\n",
            unit(host).display()
        ));
    }

    #[test]
    fn install_registers_the_daemon_and_uninstall_keeps_the_users_files() {
        let host = Host::new();
        host.loaded(NOT_FOUND);
        let status = host.ok("status");
        assert!(status.contains("installed: no"), "{status}");
        let error = host.fails("start");
        assert!(error.contains("syncroh service install"), "{error}");
        assert_eq!(host.calls(), [""; 0]);

        host.ok("install");
        assert_eq!(
            host.calls(),
            [
                "--user daemon-reload",
                "--user enable --now syncroh.service"
            ]
        );
        let text = fs::read_to_string(unit(&host)).unwrap();
        let exec = field(&text, "ExecStart=");
        for part in [
            "\" \"run\" \"--config\" \"".to_owned(),
            format!("\"{}\"", host.device.config_path().display()),
            format!("\"{}\"", host.device.path("state").display()),
            format!("\"{}\"", host.device.socket().display()),
        ] {
            assert!(exec.contains(&part), "{part} is missing in {exec}");
        }

        // Installing again updates the unit, and a running daemon restarts with it.
        running(&host);
        fs::write(unit(&host), text.replace("RestartSec=5", "RestartSec=9")).unwrap();
        host.ok("install");
        assert_eq!(fs::read_to_string(unit(&host)).unwrap(), text);
        assert_eq!(
            host.calls().last().unwrap(),
            "--user restart syncroh.service"
        );

        let status = host.ok("status");
        assert!(status.contains("running: yes (pid 42)"), "{status}");
        assert!(status.contains(unit(&host).to_str().unwrap()), "{status}");
        for verb in ["stop", "start", "restart"] {
            host.ok(verb);
            assert_eq!(host.calls(), [format!("--user {verb} syncroh.service")]);
        }

        let out = host.ok("uninstall");
        assert!(out.contains("stay"), "{out}");
        assert_eq!(
            host.calls(),
            [
                "--user disable --now syncroh.service",
                "--user daemon-reload"
            ]
        );
        assert!(!unit(&host).exists());
        assert!(host.device.config_path().exists());
    }

    #[test]
    fn a_unit_syncroh_did_not_write_is_left_alone() {
        let host = Host::new();
        host.loaded(NOT_FOUND);
        let unit = unit(&host);
        fs::create_dir_all(unit.parent().unwrap()).unwrap();

        let foreign = "[Service]\nExecStart=/usr/bin/syncroh run\n";
        let refused = |file: &std::path::Path| {
            for verb in ["install", "uninstall"] {
                let error = host.fails(verb);
                assert!(error.contains(file.to_str().unwrap()), "{error}");
            }
            assert_eq!(host.calls(), [""; 0]);
        };
        fs::write(&unit, foreign).unwrap();
        refused(&unit);
        assert_eq!(fs::read_to_string(&unit).unwrap(), foreign);

        // A link is someone else's even when its target carries syncroh's marker.
        fs::remove_file(&unit).unwrap();
        host.ok("install");
        host.calls();
        let target = host.device.path("elsewhere.service");
        fs::rename(&unit, &target).unwrap();
        std::os::unix::fs::symlink(&target, &unit).unwrap();
        refused(&unit);
        assert!(target.exists() && unit.is_symlink());

        // A unit systemd found in another directory.
        fs::remove_file(&unit).unwrap();
        host.loaded(
            "LoadState=loaded\nActiveState=active\n\
             FragmentPath=/etc/systemd/user/syncroh.service\nMainPID=42\n",
        );
        refused(std::path::Path::new("/etc/systemd/user/syncroh.service"));
        assert!(!unit.exists());
        let status = host.ok("status");
        assert!(
            status.contains("/etc/systemd/user/syncroh.service"),
            "{status}"
        );
        // Its owner decides whether it exists, the user whether it runs.
        host.ok("stop");
        assert_eq!(host.calls(), ["--user stop syncroh.service"]);
    }

    #[test]
    fn a_failing_systemctl_is_quoted() {
        let host = Host::new();
        host.loaded(NOT_FOUND);
        fs::write(host.device.path("bin/fail"), "").unwrap();
        let error = host.fails("install");
        assert!(
            error.contains("systemctl --user daemon-reload") && error.contains("the tool says no"),
            "{error}"
        );
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;

    const TARGET: &str = "gui/501/io.github.saanuregh.syncroh.daemon";

    fn plist(host: &Host) -> PathBuf {
        host.device
            .path("home/Library/LaunchAgents/io.github.saanuregh.syncroh.daemon.plist")
    }

    #[test]
    fn install_registers_the_daemon_and_uninstall_keeps_the_users_files() {
        let host = Host::new();
        let status = host.ok("status");
        assert!(status.contains("installed: no"), "{status}");
        host.ok("install");
        let bootstrap = format!("bootstrap gui/501 {}", plist(&host).display());
        assert_eq!(host.calls(), [bootstrap.as_str()]);
        let text = fs::read_to_string(plist(&host)).unwrap();
        let logs = host.device.path("state/logs");
        for part in ["<string>--log-dir</string>", logs.to_str().unwrap()] {
            assert!(text.contains(part), "{part} is missing in {text}");
        }

        host.ok("start");
        assert_eq!(host.calls(), [bootstrap.as_str()]);
        host.loaded(&format!(
            "{TARGET} = {{\n\tpath = {}\n\tstate = running\n\tpid = 42\n}}\n",
            plist(&host).display()
        ));
        let status = host.ok("status");
        assert!(status.contains("running: yes (pid 42)"), "{status}");
        host.ok("restart");
        assert_eq!(host.calls(), [format!("kickstart -k {TARGET}")]);

        fs::remove_file(host.device.path("bin/loaded")).unwrap();
        host.ok("uninstall");
        assert!(!plist(&host).exists());
        assert!(host.device.config_path().exists());
    }

    #[test]
    fn an_agent_syncroh_did_not_write_is_left_alone() {
        let host = Host::new();
        fs::create_dir_all(plist(&host).parent().unwrap()).unwrap();
        fs::write(plist(&host), "<plist/>").unwrap();
        for verb in ["install", "uninstall"] {
            let error = host.fails(verb);
            assert!(error.contains(plist(&host).to_str().unwrap()), "{error}");
        }
        fs::remove_file(plist(&host)).unwrap();
        host.loaded(&format!(
            "{TARGET} = {{\n\tpath = /Library/LaunchAgents/other.plist\n\tstate = running\n}}\n"
        ));
        let error = host.fails("install");
        assert!(
            error.contains("/Library/LaunchAgents/other.plist"),
            "{error}"
        );
        assert!(!plist(&host).exists());
        assert_eq!(host.calls(), [""; 0]);
    }
}

#[cfg(unix)]
#[test]
fn service_refuses_the_system_paths_and_an_unusable_config() {
    let host = Host::new();
    let error = host.device.fails(&["--system", "service", "status"]);
    assert!(error.contains("NixOS module"), "{error}");
    fs::remove_file(host.device.config_path()).unwrap();
    let error = host.fails("install");
    assert!(error.contains("syncroh init"), "{error}");
    assert_eq!(host.calls(), [""; 0]);
}

#[cfg(windows)]
mod logon_task {
    use std::path::PathBuf;
    use std::process::Command;

    use super::*;

    /// Removes the task even when the test fails.
    struct Installed(Device, PathBuf);

    impl Installed {
        fn service(&self, verb: &str) -> (bool, String) {
            let asked = self.0.command(&["service", verb]);
            let output = Command::new(&self.1)
                .args(asked.get_args())
                .stdin(Stdio::null())
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout).into_owned()
                + &String::from_utf8_lossy(&output.stderr);
            (output.status.success(), text)
        }

        fn ok(&self, verb: &str) -> String {
            let (success, text) = self.service(verb);
            assert!(success, "service {verb} failed:\n{text}");
            text
        }
    }

    impl Drop for Installed {
        fn drop(&mut self) {
            let _ = self.service("uninstall");
        }
    }

    /// Registers a real task for the user running it and replaces one that is there, so it runs
    /// only where `SYNCROH_TEST_LOGON_TASK` says that is fine, such as on CI.
    #[test]
    fn install_runs_the_daemon_and_uninstall_keeps_the_users_files() {
        if std::env::var_os("SYNCROH_TEST_LOGON_TASK").is_none() {
            println!("skipped: SYNCROH_TEST_LOGON_TASK is not set");
            return;
        }
        let device = Device::new("a");
        device.write_config(None, &[], None);
        // The packages put both programs in one directory; the tests' own build may have only
        // one of them, and they differ only in having a console window.
        let bin = device.path("bin");
        fs::create_dir(&bin).unwrap();
        let program = bin.join("syncroh.exe");
        for name in ["syncroh.exe", "syncroh-background.exe"] {
            fs::copy(binary(), bin.join(name)).unwrap();
        }
        let host = Installed(device, program);
        let status = host.ok("status");
        assert!(status.contains("installed: no"), "{status}");

        host.ok("install");
        let status = host.ok("status");
        assert!(status.contains("installed: yes"), "{status}");
        assert!(status.contains("running: yes (pid "), "{status}");
        assert!(host.0.ok(&["status"]).starts_with("device a "));
        assert!(host.0.path("state/logs").is_dir());

        host.ok("stop");
        host.ok("stop");
        let status = host.ok("status");
        assert!(status.contains("running: no"), "{status}");
        host.ok("start");
        host.ok("restart");
        // Installing again replaces the task and restarts the daemon.
        host.ok("install");
        assert!(host.0.ok(&["status"]).starts_with("device a "));

        host.ok("uninstall");
        let status = host.ok("status");
        assert!(status.contains("installed: no"), "{status}");
        assert!(host.0.config_path().exists());
    }
}

#[cfg(windows)]
#[test]
fn the_system_paths_are_refused() {
    let error = Device::new("a").fails(&["--system", "status"]);
    assert!(error.contains("not supported on Windows"), "{error}");
}

/// With `--log-dir` nothing reads stderr, so the reason a daemon gave up must be in the file.
#[test]
fn run_logs_to_daily_files_in_an_owner_only_directory() {
    let device = Device::new("a");
    let logs = device.path("state/logs");
    let run = |config: bool| {
        if config {
            device.write_config(None, &[], None);
        }
        device
            .command(&["run", "--log-dir", logs.to_str().unwrap()])
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap()
    };
    let read = || {
        let files: Vec<_> = fs::read_dir(&logs)
            .into_iter()
            .flatten()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert!(files.len() <= 1, "{files:?}");
        files.first().map_or(String::new(), |file| {
            let name = file.file_name().unwrap().to_str().unwrap();
            assert!(name.starts_with("syncroh.log.2"), "{name}");
            fs::read_to_string(file).unwrap()
        })
    };

    assert!(!run(false).wait().unwrap().success());
    let log = read();
    assert!(
        log.contains("ERROR") && log.contains("syncroh.toml"),
        "{log}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&logs).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }
    #[cfg(windows)]
    {
        use syncroh_windows::security::{exposure, open_dir};
        assert_eq!(exposure(&open_dir(&logs).unwrap()).unwrap(), None);
    }

    let child = run(true);
    wait_until("the daemon answers", || {
        device.run(&["status"]).status.success()
    });
    ask_to_stop(&child, &device.socket());
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    let log = read();
    assert!(log.contains("syncroh is running"), "{log}");
    assert!(!log.contains('\u{1b}'), "colour codes in {log}");
}
