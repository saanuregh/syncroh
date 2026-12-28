// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The text of the Windows logon task: the XML the Task Scheduler reads, and the command line in
//! it.

use std::fmt::Write;

use super::MARKER;

/// The task that runs `command` for the user `sid` at login.
///
/// - `InteractiveToken`: in the user's own session, without asking for the password. The
///   Credential Manager, which may hold the device key, is closed to a task without one.
/// - `ExecutionTimeLimit` `PT0S`: no limit; the default ends a task after three days.
/// - The battery settings default to not starting, and to ending the task, on battery.
/// - `RestartOnFailure`: 255 is the most the format allows.
pub fn xml(sid: &str, command: &[String]) -> String {
    let (program, arguments) = command
        .split_first()
        .map_or(("", &[][..]), |(program, rest)| (program.as_str(), rest));
    let (program, arguments) = (escape(program), escape(&command_line(arguments)));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>syncroh, which keeps folders in sync with your other devices. {MARKER}</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{sid}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{sid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>255</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{program}</Command>
      <Arguments>{arguments}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// The file `schtasks /Create /XML` reads: UTF-16 with a byte order mark, as the XML says.
pub fn file_bytes(xml: &str) -> Vec<u8> {
    std::iter::once(0xfeff)
        .chain(xml.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// Whether the task that `schtasks /Query /XML` printed is one `syncroh service install` made.
/// The tool prints it in the console's code page or in UTF-16, and [`MARKER`] is plain ASCII, so
/// it is found in both by leaving out the zero bytes.
pub fn is_ours(printed: &[u8]) -> bool {
    let text: Vec<u8> = printed.iter().copied().filter(|byte| *byte != 0).collect();
    text.windows(MARKER.len())
        .any(|part| part == MARKER.as_bytes())
}

/// `arguments` as one text that a program splits into the same arguments again. Backslashes count
/// only before a quote, where each must be doubled.
fn command_line(arguments: &[String]) -> String {
    let mut line = String::new();
    for argument in arguments {
        if !line.is_empty() {
            line.push(' ');
        }
        line.push('"');
        let mut backslashes = 0;
        for character in argument.chars() {
            match character {
                '\\' => backslashes += 1,
                '"' => {
                    let _ = write!(line, "{}", "\\".repeat(backslashes + 1));
                    backslashes = 0;
                }
                _ => backslashes = 0,
            }
            line.push(character);
        }
        line.push_str(&"\\".repeat(backslashes));
        line.push('"');
    }
    line
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_task_escapes_its_command_and_carries_the_marker() {
        let command = [
            r"C:\Program Files\syncroh\syncroh-background.exe",
            "run",
            "--config",
            r"C:\R&D <x>\ü.toml",
            "--state-dir",
            r"D:\state\",
        ];
        let xml = xml("S-1-5-21-1-2-3-1001", &command.map(str::to_owned));
        for part in [
            r"<Command>C:\Program Files\syncroh\syncroh-background.exe</Command>",
            r#"<Arguments>"run" "--config" "C:\R&amp;D &lt;x&gt;\ü.toml" "--state-dir" "D:\state\\"</Arguments>"#,
            "<UserId>S-1-5-21-1-2-3-1001</UserId>",
            "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
        ] {
            assert!(xml.contains(part), "{part} is missing in {xml}");
        }

        let file = file_bytes(&xml);
        assert_eq!(file[..4], [0xff, 0xfe, b'<', 0]);
        assert!(is_ours(&file));
        assert!(is_ours(xml.as_bytes()));
        assert!(!is_ours(xml.replace(MARKER, "Mine").as_bytes()));
    }

    #[test]
    fn quotes_and_the_backslashes_before_them_are_escaped() {
        let line = command_line(&[r#"a\"b\\c"#.to_owned(), String::new()]);
        assert_eq!(line, r#""a\\\"b\\c" """#);
    }
}
