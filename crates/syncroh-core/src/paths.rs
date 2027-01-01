// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Path safety, NFC keys, and the case and Windows name rules.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};
use unicode_normalization::{UnicodeNormalization, is_nfc};

const METADATA_DIR: &str = ".syncroh";
const METADATA_DIR_SHORT_PREFIX: &str = "syncro~";

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, thiserror::Error,
)]
pub enum PathError {
    #[error("path is empty")]
    Empty,
    #[error("path is absolute")]
    Absolute,
    #[error("path has an empty component")]
    EmptyComponent,
    #[error("path has a `.` or `..` component")]
    DotComponent,
    #[error("path contains a NUL byte")]
    Nul,
    #[error("path is inside the reserved `.syncroh` directory")]
    Reserved,
    #[error("path is not in Unicode NFC form")]
    NotNfc,
}

/// Why a name is skipped on this device and listed in `syncroh status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum InvalidReason {
    NotUtf8,
    NormalizationTwin,
    CaseClash,
    /// The system or the filesystem does not allow the name ([`Target::windows_names`],
    /// [`Target::no_special_chars`]).
    WindowsName,
    Unsafe(PathError),
    /// The entry is a symlink and this device's filesystem has none ([`Target::no_symlinks`]).
    /// It belongs to the entry's kind, not its name: a file later put at the path can exist.
    /// Last, because the index store encodes the variants by position.
    NoSymlinks,
}

/// A safe, relative, `/`-separated path in NFC form: the index key for a file.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NfcPath(String);

impl NfcPath {
    /// Accepts only paths already in NFC form; used for paths received from peers.
    pub fn parse(path: &str) -> Result<NfcPath, PathError> {
        if !is_nfc(path) {
            return Err(PathError::NotNfc);
        }
        check_safe(path)?;
        Ok(NfcPath(path.to_owned()))
    }

    /// Normalizes to NFC, then applies the same checks as [`NfcPath::parse`].
    pub fn normalize(path: &str) -> Result<NfcPath, PathError> {
        NfcPath::parse(&path.nfc().collect::<String>())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    pub fn file_name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or(&self.0)
    }
}

impl TryFrom<String> for NfcPath {
    type Error = PathError;

    fn try_from(path: String) -> Result<NfcPath, PathError> {
        NfcPath::parse(&path)
    }
}

impl From<NfcPath> for String {
    fn from(path: NfcPath) -> String {
        path.0
    }
}

impl fmt::Display for NfcPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for NfcPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NfcPath({:?})", self.0)
    }
}

fn check_safe(path: &str) -> Result<(), PathError> {
    if path.is_empty() {
        return Err(PathError::Empty);
    }
    if path.contains('\0') {
        return Err(PathError::Nul);
    }
    if path.starts_with('/') || path.starts_with('\\') || has_drive_prefix(path) {
        return Err(PathError::Absolute);
    }
    for component in path.split('/') {
        if component.is_empty() {
            return Err(PathError::EmptyComponent);
        }
        // Windows also splits on `\` and drops trailing dots and spaces, and HFS+ ignores
        // default-ignorable code points, so `a\..\b`, `.. ` and `.\u{200C}.` must not pass as
        // plain names.
        if component
            .split('\\')
            .any(|part| trim_dots_and_spaces(&strip_ignorable(part)).is_empty())
        {
            return Err(PathError::DotComponent);
        }
        if is_metadata_dir_variant(component) {
            return Err(PathError::Reserved);
        }
    }
    Ok(())
}

fn has_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn trim_dots_and_spaces(name: &str) -> &str {
    name.trim_end_matches(['.', ' '])
}

/// Decision 59, extended to the aliases git guards against for `.git` (`is_hfs_dotgit`,
/// `is_ntfs_dotgit`): each part split on `\` and `:` (NTFS streams) is compared after dropping
/// default-ignorable code points (HFS+), case folding, NFC and stripping trailing dots and
/// spaces, and the NTFS short name `SYNCRO~<digits>` matches too.
fn is_metadata_dir_variant(component: &str) -> bool {
    component.split(['\\', ':']).any(|part| {
        let folded = case_fold(&strip_ignorable(part));
        let name = trim_dots_and_spaces(&folded);
        name == METADATA_DIR || is_metadata_dir_short_name(name)
    })
}

fn is_metadata_dir_short_name(name: &str) -> bool {
    name.strip_prefix(METADATA_DIR_SHORT_PREFIX)
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// Removes Unicode Default_Ignorable_Code_Point characters.
fn strip_ignorable(text: &str) -> String {
    text.chars()
        .filter(|&c| {
            !matches!(c,
                '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}' | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF0}'..='\u{FFF8}'
                | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}')
        })
        .collect()
}

/// Upper then lower case approximates full case folding (`ſ` and `S` both become `s`), so a
/// name matches more spellings, never fewer.
pub(crate) fn case_fold(text: &str) -> String {
    let nfc: String = text.nfc().collect();
    nfc.to_uppercase().to_lowercase().nfc().collect()
}

/// A local name as found on disk, with its NFC key or the reason it is skipped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalName {
    pub disk_name: Vec<u8>,
    pub key: Result<NfcPath, InvalidReason>,
}

/// Checks the relative paths of one scan, given as raw bytes with `/` separators. Names that are
/// not UTF-8, unsafe, or that share an NFC key with a differently spelled name (at any level) are
/// marked invalid; all twins are marked, so neither overwrites the other.
pub fn check_local_names(disk_names: &[Vec<u8>]) -> Vec<LocalName> {
    let keys: Vec<Result<NfcPath, InvalidReason>> = disk_names
        .iter()
        .map(|raw| {
            let text = std::str::from_utf8(raw).map_err(|_| InvalidReason::NotUtf8)?;
            NfcPath::normalize(text).map_err(InvalidReason::Unsafe)
        })
        .collect();
    let spellings: Vec<(&str, &str)> = disk_names
        .iter()
        .zip(&keys)
        .filter_map(|(raw, key)| {
            Some((std::str::from_utf8(raw).ok()?, key.as_ref().ok()?.as_str()))
        })
        .collect();
    let twins = clashing(&spellings);
    disk_names
        .iter()
        .zip(keys)
        .map(|(raw, key)| {
            let key = key.and_then(|key| {
                let spelling = std::str::from_utf8(raw).unwrap_or_default();
                if twins.contains(spelling) {
                    Err(InvalidReason::NormalizationTwin)
                } else {
                    Ok(key)
                }
            });
            LocalName {
                disk_name: raw.clone(),
                key,
            }
        })
        .collect()
}

/// What a device's filesystem can hold. The default holds everything.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Target {
    pub case_insensitive: bool,
    pub windows_names: bool,
    /// Names cannot have the characters Windows forbids (Android shared storage, FAT, exFAT);
    /// the other Windows rules do not apply.
    pub no_special_chars: bool,
    /// Exec bits are not stored (FAT, exFAT, Windows, Android shared storage). What a scan
    /// reads there says nothing, so this device never changes a file's bit in its records.
    pub no_exec_bit: bool,
    /// Symlinks cannot be created, so incoming ones are listed
    /// ([`InvalidReason::NoSymlinks`]) and never written.
    pub no_symlinks: bool,
}

impl Target {
    /// Whether every entry can be created here, whatever its name and kind.
    pub fn holds_every_entry(self) -> bool {
        !self.case_insensitive && !self.windows_names && !self.no_special_chars && !self.no_symlinks
    }
}

/// Returns the paths whose names cannot exist on `target`, with the reason. Every member of a case
/// clash is listed, including paths under clashing directories, so none overwrites another.
pub fn unrepresentable(paths: &[NfcPath], target: Target) -> BTreeMap<NfcPath, InvalidReason> {
    let mut invalid: BTreeMap<NfcPath, InvalidReason> = paths
        .iter()
        .filter(|path| refused_name(path, target))
        .map(|path| (path.clone(), InvalidReason::WindowsName))
        .collect();
    if target.case_insensitive {
        let mut names = CaseNames::default();
        for path in paths {
            names.add(path);
        }
        for path in paths.iter().filter(|path| names.clash(path)) {
            invalid
                .entry(path.clone())
                .or_insert(InvalidReason::CaseClash);
        }
    }
    invalid
}

/// Whether `target` does not allow the name of `path` or of a directory above it, whatever else
/// is there.
pub(crate) fn refused_name(path: &NfcPath, target: Target) -> bool {
    if target.windows_names {
        path.components().any(is_windows_invalid)
    } else {
        target.no_special_chars && path.components().any(has_special_char)
    }
}

/// Names on a case-insensitive filesystem, with the directories above them.
#[derive(Default)]
pub(crate) struct CaseNames<'a>(HashMap<String, BTreeSet<&'a str>>);

impl<'a> CaseNames<'a> {
    pub(crate) fn add(&mut self, path: &'a NfcPath) {
        let key = case_fold(path.as_str());
        for (spelling, key) in prefixes(path.as_str()).zip(prefixes(&key)) {
            match self.0.get_mut(key) {
                Some(spellings) => {
                    spellings.insert(spelling);
                }
                None => {
                    self.0.insert(key.to_owned(), BTreeSet::from([spelling]));
                }
            }
        }
    }

    /// Whether `path` or a directory above it is there in another spelling.
    pub(crate) fn clash(&self, path: &NfcPath) -> bool {
        let key = case_fold(path.as_str());
        prefixes(path.as_str())
            .zip(prefixes(&key))
            .any(|(spelling, key)| {
                self.0
                    .get(key)
                    .is_some_and(|there| there.iter().any(|other| *other != spelling))
            })
    }
}

/// Takes `(spelling, key)` pairs whose components line up and returns the spellings that have a
/// prefix sharing its key with a differently spelled prefix.
fn clashing<'a>(paths: &[(&'a str, &str)]) -> BTreeSet<&'a str> {
    let mut spellings_by_key: BTreeMap<String, BTreeSet<&'a str>> = BTreeMap::new();
    for (spelling, key) in paths {
        for (spelling_prefix, key_prefix) in prefixes(spelling).zip(prefixes(key)) {
            spellings_by_key
                .entry(key_prefix.to_owned())
                .or_default()
                .insert(spelling_prefix);
        }
    }
    paths
        .iter()
        .filter(|(_, key)| prefixes(key).any(|key_prefix| spellings_by_key[key_prefix].len() > 1))
        .map(|(spelling, _)| *spelling)
        .collect()
}

pub(crate) fn prefixes(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/')
        .map(|(end, _)| &path[..end])
        .chain(std::iter::once(path))
}

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM0", "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³", "LPT0", "LPT1", "LPT2", "LPT3",
    "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
];

fn has_special_char(name: &str) -> bool {
    name.chars()
        .any(|c| c < ' ' || matches!(c, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*'))
}

fn is_windows_invalid(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let reserved = WINDOWS_RESERVED
        .iter()
        .any(|reserved| base.to_uppercase() == *reserved);
    has_special_char(name) || reserved || name.ends_with(['.', ' '])
}
