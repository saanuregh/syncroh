// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A folder's `ignore` patterns in gitignore syntax (decisions 24, 52), matched on folder
//! paths without reading any ignore file from disk.

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use syncroh_core::index::Kind;
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::IgnoreMatcher;

/// Always ignored, before the folder's own patterns, which may re-include them with `!`:
/// the metadata directory, OS junk and editor temp files.
const BUILT_IN: &[&str] = &[
    "/.syncroh/",
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "*~",
    ".*.swp",
    ".*.swo",
    ".#*",
    "\\#*#",
];

#[derive(Debug, thiserror::Error)]
#[error("invalid ignore pattern {pattern:?}")]
pub struct IgnoreError {
    pub pattern: String,
    #[source]
    source: ignore::Error,
}

#[derive(Clone, Debug)]
pub struct IgnoreRules {
    matcher: Gitignore,
}

impl IgnoreRules {
    pub fn new(patterns: &[String]) -> Result<IgnoreRules, IgnoreError> {
        // Root "." keeps the matcher from stripping a prefix off folder-relative paths.
        let mut builder = GitignoreBuilder::new(".");
        let lines = BUILT_IN
            .iter()
            .copied()
            .chain(patterns.iter().map(String::as_str));
        for line in lines {
            builder.add_line(None, line).map_err(|source| IgnoreError {
                pattern: line.to_owned(),
                source,
            })?;
        }
        let matcher = builder.build().map_err(|source| IgnoreError {
            pattern: String::new(),
            source,
        })?;
        Ok(IgnoreRules { matcher })
    }

    /// Whether `path`, or a directory above it, is ignored.
    pub fn is_ignored(&self, path: &str, is_dir: bool) -> bool {
        self.matcher
            .matched_path_or_any_parents(path, is_dir)
            .is_ignore()
    }

    /// Matches a raw on-disk path through its NFC form when it has one, so patterns written
    /// in NFC also match decomposed names.
    pub(crate) fn is_ignored_raw(&self, raw: &[u8], is_dir: bool) -> bool {
        let text = String::from_utf8_lossy(raw);
        match NfcPath::normalize(&text) {
            Ok(path) => self.is_ignored(path.as_str(), is_dir),
            Err(_) => self.is_ignored(&text, is_dir),
        }
    }

    /// The matcher the planner takes, which passes each record's kind: a directory-only
    /// pattern such as `build/` ignores a directory named `build` and what is below it, not a
    /// file of that name, the same as the scanner.
    pub fn matcher(&self) -> IgnoreMatcher {
        let rules = self.clone();
        IgnoreMatcher::new(move |path, kind| rules.is_ignored(path.as_str(), kind == Kind::Dir))
    }
}
