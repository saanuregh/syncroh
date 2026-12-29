// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! On Windows, a value under the user's `Run` registry key, which the installer in
//! `packaging/windows` writes too.
//!
//! A value cannot hold a comment, so what it starts tells whose it is: one that does not start
//! this program belongs to someone else and is left alone.

use std::path::Path;

use anyhow::{Context, Result, bail};
use syncroh_windows::command_line;
use syncroh_windows::registry::{self, Value};

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// What the user switched off in the Task Manager or the Settings, which keep the `Run` value.
const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

pub struct RunKey {
    run: String,
    approved: String,
    name: String,
    /// The command line that starts this program with the paths it got.
    line: String,
}

impl RunKey {
    pub fn new(command: &[String]) -> Option<RunKey> {
        Some(RunKey {
            run: RUN.to_owned(),
            approved: APPROVED.to_owned(),
            name: format!("{}.tray", crate::APP_ID),
            line: command_line::join(command),
        })
    }

    pub fn state(&self) -> Option<bool> {
        match registry::read(&self.run, &self.name).ok()? {
            None => Some(false),
            Some(Value::Text(line)) if file_name(&line) == file_name(&self.line) => {
                Some(!self.switched_off())
            }
            Some(_) => None,
        }
    }

    pub fn set(&self, on: bool) -> Result<()> {
        let entry = format!(r"HKEY_CURRENT_USER\{}\{}", self.run, self.name);
        if self.state().is_none() {
            bail!("{entry} was not written by this program; change it there");
        }
        if on {
            registry::write_text(&self.run, &self.name, &self.line)
        } else {
            registry::delete(&self.run, &self.name)
        }
        .with_context(|| format!("changing {entry}"))?;
        // Without it the entry counts as switched on, and the next one starts afresh.
        registry::delete(&self.approved, &self.name)
            .with_context(|| format!(r"changing HKEY_CURRENT_USER\{}", self.approved))
    }

    /// Windows does not document the format: the first byte is odd when the entry is off.
    fn switched_off(&self) -> bool {
        match registry::read(&self.approved, &self.name) {
            Ok(Some(Value::Binary(data))) => data.first().is_some_and(|flags| flags & 1 == 1),
            _ => false,
        }
    }
}

fn file_name(line: &str) -> Option<String> {
    let name = Path::new(command_line::program(line)).file_name()?;
    Some(name.to_string_lossy().to_lowercase())
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    fn reg(args: &[&str]) {
        let status = Command::new("reg").args(args).status().unwrap();
        assert!(status.success(), "reg {args:?}");
    }

    /// Works on a key of its own, never on the real `Run` key.
    #[test]
    fn it_changes_only_its_own_value_and_heeds_the_off_switch() {
        let key = format!(r"Software\syncroh-tray-test-{}", std::process::id());
        let (run, approved) = (format!(r"{key}\Run"), format!(r"{key}\Approved"));
        let (run_path, approved_path) = (format!(r"HKCU\{run}"), format!(r"HKCU\{approved}"));
        let entry = RunKey {
            run: run.clone(),
            approved: approved.clone(),
            name: "it".to_owned(),
            line: command_line::join(&[
                r"C:\a b\syncroh-tray.exe".to_owned(),
                "--config".to_owned(),
                r"D:\ü.toml".to_owned(),
            ]),
        };
        assert_eq!(entry.state(), Some(false));
        entry.set(false).unwrap();
        entry.set(true).unwrap();
        assert_eq!(entry.state(), Some(true));
        assert_eq!(
            registry::read(&run, "it").unwrap(),
            Some(Value::Text(
                r#""C:\a b\syncroh-tray.exe" "--config" "D:\ü.toml""#.to_owned()
            ))
        );

        let switch = |data: &str| {
            reg(&[
                "add",
                &approved_path,
                "/v",
                "it",
                "/t",
                "REG_BINARY",
                "/d",
                data,
                "/f",
            ]);
        };
        switch("030000004e5c1a2b3c4dd901");
        assert_eq!(entry.state(), Some(false));
        entry.set(true).unwrap();
        assert_eq!(entry.state(), Some(true));
        switch("020000000000000000000000");
        assert_eq!(entry.state(), Some(true));
        entry.set(false).unwrap();
        assert_eq!(registry::read(&run, "it").unwrap(), None);
        assert_eq!(registry::read(&approved, "it").unwrap(), None);

        // A copy of this program elsewhere counts as this one; another program does not.
        reg(&[
            "add",
            &run_path,
            "/v",
            "it",
            "/d",
            r"E:\Syncroh-Tray.exe",
            "/f",
        ]);
        assert_eq!(entry.state(), Some(true));
        reg(&["add", &run_path, "/v", "it", "/d", r"C:\other.exe", "/f"]);
        assert_eq!(entry.state(), None);
        entry.set(true).unwrap_err();
        entry.set(false).unwrap_err();
        reg(&[
            "add",
            &run_path,
            "/v",
            "it",
            "/t",
            "REG_DWORD",
            "/d",
            "1",
            "/f",
        ]);
        assert_eq!(entry.state(), None);
        reg(&["delete", &format!(r"HKCU\{key}"), "/f"]);
    }
}
