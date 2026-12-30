//! Checks of all named inputs before ryp asks for a password.

use std::path::{Path, PathBuf};

/// The name for a restored directory if the first one is taken.
pub(crate) fn restored_path(path: &Path) -> PathBuf {
    let mut path = path.as_os_str().to_os_string();
    path.push(" (restored)");
    path.into()
}
