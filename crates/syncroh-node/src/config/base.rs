// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which `syncroh.toml` is meant, and whether its folder paths may be relative.
//!
//! Folder paths are absolute, except for an app that names a folder base
//! (`NodeOptions::folder_base`): iOS gives an app's directories a new absolute path on updates.
//! With a base every folder is a directory below it and is written relative to it; anything
//! else, and any path with `..`, is refused.

use std::path::{Component, Path, PathBuf};

use super::{Config, ConfigError, FolderConfig, RawConfig};

/// A `syncroh.toml` and the directory its relative folder paths are below, if it may have any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigFile {
    path: PathBuf,
    folder_base: Option<PathBuf>,
}

impl ConfigFile {
    pub fn new(path: impl Into<PathBuf>, folder_base: Option<PathBuf>) -> ConfigFile {
        ConfigFile {
            path: path.into(),
            folder_base,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads and validates the file; every folder path in the result is absolute.
    pub fn load(&self) -> Result<Config, ConfigError> {
        let text = std::fs::read_to_string(&self.path).map_err(|source| ConfigError::Read {
            path: self.path.clone(),
            source,
        })?;
        self.parse(&text)
    }

    /// [`ConfigFile::load`] for `text` instead of what the file holds.
    pub(super) fn parse(&self, text: &str) -> Result<Config, ConfigError> {
        let mut raw: RawConfig = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: self.path.clone(),
            source: Box::new(source),
        })?;
        if let Some(base) = &self.folder_base {
            for folder in &mut raw.folders {
                folder.path = base.join(self.below_base(base, &folder.id, &folder.path)?);
            }
        }
        raw.validate(&self.path)
    }

    /// The path of `folder` as the file holds it.
    pub(super) fn written_path(&self, folder: &FolderConfig) -> Result<PathBuf, ConfigError> {
        match &self.folder_base {
            Some(base) => self.below_base(base, &folder.id, &folder.path),
            None => Ok(folder.path.clone()),
        }
    }

    /// `path`, relative or below `base`, as a path relative to `base`.
    fn below_base(&self, base: &Path, id: &str, path: &Path) -> Result<PathBuf, ConfigError> {
        let refuse = |why: &str| ConfigError::Invalid {
            path: self.path.clone(),
            message: format!("folder {id:?}: path {} {why}", path.display()),
        };
        let not_below = || refuse(&format!("is not below {}", base.display()));
        if !base.is_absolute() {
            return Err(refuse(&format!(
                "cannot be found, because the folder base {} is not absolute",
                base.display()
            )));
        }
        if path.components().any(|part| part == Component::ParentDir) {
            return Err(refuse("may not contain \"..\""));
        }
        let relative = if path.has_root() || path.is_absolute() {
            match path.strip_prefix(base) {
                Ok(relative) => relative.to_owned(),
                // The two may spell one directory differently: iOS has /var and /private/var.
                Err(_) => {
                    let (path, base) = (path.canonicalize(), base.canonicalize());
                    let (Ok(path), Ok(base)) = (path, base) else {
                        return Err(not_below());
                    };
                    path.strip_prefix(base).map_err(|_| not_below())?.to_owned()
                }
            }
        } else {
            path.components()
                .filter(|part| *part != Component::CurDir)
                .collect()
        };
        if relative.as_os_str().is_empty() {
            return Err(not_below());
        }
        Ok(relative)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn parse(base: Option<&str>, folder: &str) -> Result<PathBuf, String> {
        let file = ConfigFile::new("syncroh.toml", base.map(PathBuf::from));
        let text =
            format!("[device]\nname = \"a\"\n\n[[folder]]\nid = \"photos\"\npath = {folder:?}\n");
        match file.parse(&text) {
            Ok(config) => Ok(config.folders[0].path.clone()),
            Err(error) => Err(error.to_string()),
        }
    }

    #[test]
    fn folder_paths_resolve_below_the_base_only() {
        let base = Some("/app/Documents");
        for (path, resolved) in [
            ("photos", "/app/Documents/photos"),
            ("./My Photos/2026", "/app/Documents/My Photos/2026"),
            ("/app/Documents/photos", "/app/Documents/photos"),
        ] {
            assert_eq!(parse(base, path).unwrap(), Path::new(resolved));
        }
        for path in ["../photos", "photos/../../x", "/app/Documents/../x"] {
            let error = parse(base, path).unwrap_err();
            assert!(error.contains("may not contain \"..\""), "{path}: {error}");
        }
        for path in ["", ".", "/app/Documents", "/app/Documents2", "/etc"] {
            let error = parse(base, path).unwrap_err();
            assert!(error.contains("is not below"), "{path}: {error}");
        }
        let error = parse(Some("Documents"), "photos").unwrap_err();
        assert!(error.contains("base Documents is not absolute"), "{error}");
    }

    #[test]
    fn without_a_base_folder_paths_are_absolute() {
        let error = parse(None, "photos").unwrap_err();
        assert!(
            error.ends_with("folder \"photos\": path photos is not absolute"),
            "{error}"
        );
        assert_eq!(parse(None, "/x/../y").unwrap(), Path::new("/x/../y"));
    }
}
