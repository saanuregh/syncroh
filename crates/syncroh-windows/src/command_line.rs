// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Command lines as Windows programs read them: one text that each program splits by itself.

use std::fmt::Write;

/// `arguments` as one text that a program splits into the same arguments again. Backslashes count
/// only before a quote, where each must be doubled.
pub fn join(arguments: &[String]) -> String {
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

/// The program `line` starts, which is its first argument. Backslashes have no special meaning
/// in it, unlike in the others.
pub fn program(line: &str) -> &str {
    let line = line.trim_start();
    match line.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(rest),
        None => line.split([' ', '\t']).next().unwrap_or(line),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_and_the_backslashes_before_them_are_escaped() {
        let line = join(&[r#"a\"b\\c"#.to_owned(), String::new()]);
        assert_eq!(line, r#""a\\\"b\\c" """#);
    }

    #[test]
    fn the_program_is_the_first_argument() {
        let line = join(&[r"C:\a b\x.exe", "--config", r"D:\y"].map(str::to_owned));
        assert_eq!(program(&line), r"C:\a b\x.exe");
        assert_eq!(program(r" C:\x.exe --open"), r"C:\x.exe");
        assert_eq!(program(""), "");
    }
}
