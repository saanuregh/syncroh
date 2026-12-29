// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The text of the Windows logon task: the XML the Task Scheduler reads, and the command line in
//! it.

use syncroh_node::text::xml_escaped;
use syncroh_windows::command_line::join;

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
    let (program, arguments) = (xml_escaped(program), xml_escaped(&join(arguments)));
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
pub fn is_ours(printed: &[u8]) -> bool {
    holds(printed, MARKER)
}

/// Whether the printed task's command has the path `argument`. How characters outside ASCII are
/// printed differs between systems, so a path with one counts as found.
pub fn names(printed: &[u8], argument: &str) -> bool {
    !argument.is_ascii() || holds(printed, &xml_escaped(argument))
}

/// The tool prints in the console's code page or in UTF-16, so ASCII text is found in both by
/// leaving out the zero bytes.
fn holds(printed: &[u8], text: &str) -> bool {
    let printed: Vec<u8> = printed.iter().copied().filter(|byte| *byte != 0).collect();
    printed
        .windows(text.len())
        .any(|part| part == text.as_bytes())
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
        assert!(names(&file, r"D:\state") && !names(&file, r"D:\other"));
        assert!(names(&file, r"C:\R&D <x>\ü.toml"));
    }
}
