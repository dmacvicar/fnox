//! A directory for one sandboxed command, for backends that share the
//! machine's filesystem with it and hide the real `/tmp`.

use crate::error::{FnoxError, Result};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Holds the command's temporary directory and a copy of the proxy's CA.
/// Removed when dropped.
pub(super) struct PrivateDir {
    dir: tempfile::TempDir,
}

impl PrivateDir {
    pub fn new() -> Result<Self> {
        let error = |error: std::io::Error| {
            FnoxError::Config(format!("failed to create the sandbox directory: {error}"))
        };
        let dir = tempfile::Builder::new()
            .prefix("fnox-sandbox-")
            .tempdir()
            .map_err(error)?;
        std::fs::create_dir(dir.path().join("tmp")).map_err(error)?;
        Ok(Self { dir })
    }

    /// The whole directory, which the command may read but not write.
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// The temporary directory the command may write.
    pub fn temp_dir(&self) -> PathBuf {
        self.dir.path().join("tmp")
    }

    /// Copies the proxy's CA bundle to where the command can read it.
    pub fn place_ca(&self, ca: &Path) -> Result<PathBuf> {
        let target = self.dir.path().join("ca.pem");
        std::fs::copy(ca, &target).map_err(|error| {
            FnoxError::Config(format!(
                "failed to copy the proxy CA into the sandbox: {error}"
            ))
        })?;
        Ok(target)
    }

    /// The variables that point the command at its temporary directory.
    pub fn env(&self) -> Vec<(String, OsString)> {
        let temp = self.temp_dir().into_os_string();
        ["TMPDIR", "TMP", "TEMP"]
            .map(|key| (key.to_string(), temp.clone()))
            .into()
    }
}
