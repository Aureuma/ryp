use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use getopts::Matches;

use crate::cli::{CryptDirection, DEFAULT_FILE_SUFFIX, LEGACY_FILE_SUFFIX};
use crate::commands::plan::{self, PlanOptions};
use crate::commands::{Destination, Job, Source};
use crate::io_streams::{InputStream, OutputStream};
use crate::tree::name::printable;
use crate::{ReaderFactory, WriterFactory};

pub(super) fn get_input_output_streams(
    matches: &Matches,
    direction: CryptDirection,
    force: bool,
    interactive: bool,
    open_stdin: ReaderFactory,
    open_stdout: WriterFactory,
) -> anyhow::Result<Vec<Job>> {
    let suffixes = Suffixes::new(matches.opt_str("S"))?;
    let output = matches.opt_str("o").map(PathBuf::from);
    let stream_mode = matches.opt_present("s") || matches.free.is_empty() || matches.free == ["-"];

    if output.is_some() {
        ensure!(
            direction != CryptDirection::Verify,
            "--output (-o) can't be used with --verify, which writes nothing."
        );
        ensure!(
            !stream_mode,
            "--output (-o) needs a named input. Streaming mode writes to standard output."
        );
        ensure!(
            matches.free.len() == 1,
            "--output (-o) works with exactly one input."
        );
    }

    if stream_mode {
        ensure!(
            matches.free.len() <= 1,
            "Streaming mode only supports a single input"
        );
        let input = match matches.free.first().map(String::as_str) {
            None | Some("-") => InputStream::Stdin { open_stdin },
            // NOTE: In theory, `path` could point to stdin (e.g. '/dev/stdin'), in which case
            // ideally we need to replicate the logic above that checks that we don't print binary
            // data to TTY. In practice, though, we ignore this case as it's hard to do correctly.
            Some(path) => {
                let path = PathBuf::from(path);
                check_stream_input(&path, direction, &suffixes)?;
                InputStream::FileStream { path }
            }
        };
        let destination = match direction {
            CryptDirection::Verify => Destination::Nothing,
            CryptDirection::Encrypt | CryptDirection::Decrypt => {
                Destination::Stdout(OutputStream::Stdout { open_stdout })
            }
        };

        Ok(vec![Job {
            source: Source::Bytes(input),
            destination: Ok(destination),
        }])
    } else {
        // Regular "file" mode.
        if matches.free.iter().any(|s| s.trim() == "-") {
            bail!(
                "Stdin/stdout designator '-' can only be specified once and no other files can be processed at the same time."
            );
        }

        Ok(plan::plan_named_inputs(
            &matches.free,
            &PlanOptions {
                direction,
                suffixes: &suffixes,
                output: output.as_deref(),
                force,
                interactive,
            },
        ))
    }
}

fn check_stream_input(
    path: &Path,
    direction: CryptDirection,
    suffixes: &Suffixes,
) -> anyhow::Result<()> {
    let metadata = fs::metadata(path)
        .with_context(|| format!("Error opening '{}'", printable(path.as_os_str())))?;
    if metadata.is_dir() {
        if direction != CryptDirection::Encrypt {
            return Err(plan::not_an_encrypted_file(path, suffixes));
        }
        bail!(
            "{}: Streaming mode (-s) does not support folders. Leave out -s to encrypt the folder to a named archive.",
            printable(path.as_os_str())
        );
    }
    Ok(())
}

/// Names of encrypted files. The suffixes have no leading '.'. New files get the first one.
pub(crate) struct Suffixes(Vec<String>);

impl Suffixes {
    /// `custom` is the value of `--suffix`. It replaces the default suffixes.
    pub fn new(custom: Option<String>) -> anyhow::Result<Suffixes> {
        let Some(custom) = custom else {
            return Ok(Suffixes(vec![
                DEFAULT_FILE_SUFFIX.into(),
                LEGACY_FILE_SUFFIX.into(),
            ]));
        };
        let suffix = custom.strip_prefix('.').unwrap_or(&custom);
        ensure!(!suffix.is_empty(), "suffix can't be empty");
        // The same rules as `tree::name::check`, for the end of a name.
        ensure!(
            !suffix.contains(|c: char| c.is_control() || r#"/\<>:"|?*"#.contains(c))
                && !suffix.ends_with(['.', ' ']),
            "suffix '{}' can't be used in a file name",
            printable(suffix.as_ref())
        );
        Ok(Suffixes(vec![suffix.into()]))
    }

    /// The name without its suffix, or `None` if it does not look encrypted.
    fn strip<'a>(name: &'a str, suffixes: &[String]) -> Option<&'a str> {
        suffixes
            .iter()
            .find_map(|suffix| name.strip_suffix(suffix.as_str())?.strip_suffix('.'))
            .filter(|stem| !stem.is_empty())
    }

    pub fn looks_encrypted(&self, path: &Path) -> bool {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        Self::strip(&name, &self.0).is_some()
    }

    /// Adds the active suffix. The path has no trailing separator.
    pub fn encrypted_path(&self, path: &Path) -> PathBuf {
        let mut path = path.as_os_str().to_os_string();
        path.push(".");
        path.push(&self.0[0]);
        path.into()
    }

    pub fn decrypted_path(&self, path: &Path) -> anyhow::Result<PathBuf> {
        // --force can't override this check because it's not clear how to adjust the file name.
        let stem = path
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(|name| Self::strip(name, &self.0))
            .with_context(|| {
                format!(
                    "{}: File doesn't have an encrypted extension, skipping. Did you mean to encrypt (-e) this file? Use --output (-o) or streaming mode (-s) to override.",
                    printable(path.as_os_str())
                )
            })?;
        sibling(path, stem).with_context(|| {
            format!(
                "{}: Without its suffix this is not a file name. Choose the output with --output (-o).",
                printable(path.as_os_str())
            )
        })
    }

    /// Checks that decryption without options can reverse the name given with `--output`.
    pub fn check_encrypted_path(&self, path: &Path) -> anyhow::Result<()> {
        ensure!(
            path.file_name()
                .and_then(OsStr::to_str)
                .and_then(|name| Self::strip(name, &self.0[..1]))
                .is_some_and(|stem| sibling(path, stem).is_some()),
            "--output (-o): The name '{}' must end with '.{}' and have a name before it.",
            printable(path.as_os_str()),
            self.0[0]
        );
        Ok(())
    }
}

/// Another name in the same directory. `None` if the name leads elsewhere, like `..` or a drive.
fn sibling(path: &Path, name: &str) -> Option<PathBuf> {
    let sibling = path.with_file_name(name);
    (sibling.file_name() == Some(name.as_ref())).then_some(sibling)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn custom(suffix: &str) -> anyhow::Result<Suffixes> {
        Suffixes::new(Some(suffix.into()))
    }

    #[test]
    fn encrypted_names() -> anyhow::Result<()> {
        let default = Suffixes::new(None)?;
        for (input, output) in [
            ("notes.txt", "notes.txt.ryp"),
            ("a/Photos", "a/Photos.ryp"),
            ("my.project", "my.project.ryp"),
            (".git", ".git.ryp"),
            (".ryp", ".ryp.ryp"),
            ("ends.", "ends..ryp"),
        ] {
            let encrypted = default.encrypted_path(input.as_ref());
            assert_eq!(encrypted, Path::new(output));
            assert_eq!(default.decrypted_path(&encrypted)?, Path::new(input));
        }
        assert_eq!(
            custom(".lock")?.encrypted_path("Photos".as_ref()),
            Path::new("Photos.lock")
        );
        Ok(())
    }

    #[test]
    fn decrypted_names() -> anyhow::Result<()> {
        let default = Suffixes::new(None)?;
        for (input, output) in [
            ("notes.txt.ryp", "notes.txt"),
            ("dir/old.rypt", "dir/old"),
            ("a.ryp.ryp", "a.ryp"),
            ("...a.ryp", "...a"),
        ] {
            assert_eq!(
                default.decrypted_path(input.as_ref())?,
                Path::new(output),
                "{input}"
            );
        }
        for input in [
            "..ryp",
            "...ryp",
            "dir/..ryp",
            "dir/...ryp",
            ".ryp",
            "dir/.ryp",
            "ryp",
            "a.txt",
            "a.RYP",
        ] {
            assert!(default.decrypted_path(input.as_ref()).is_err(), "{input}");
        }

        let tar = custom("tar.enc")?;
        assert_eq!(tar.decrypted_path("x.tar.enc".as_ref())?, Path::new("x"));
        assert!(tar.decrypted_path("x.enc".as_ref()).is_err());
        assert!(tar.decrypted_path("x.ryp".as_ref()).is_err());
        Ok(())
    }

    #[test]
    fn encrypted_looking_names() -> anyhow::Result<()> {
        let default = Suffixes::new(None)?;
        for (name, expected) in [
            ("a.ryp", true),
            ("dir/a.rypt", true),
            (".ryp", false),
            ("a.ryp.txt", false),
            ("aryp", false),
        ] {
            assert_eq!(default.looks_encrypted(name.as_ref()), expected, "{name}");
        }
        assert!(!custom("lock")?.looks_encrypted("a.ryp".as_ref()));
        Ok(())
    }

    #[test]
    fn invalid_suffixes() {
        for suffix in [
            "", ".", "..", "a/b", "/", "a\\b", "a:b", "a*", "a?", "a|b", "<a>", "\"", "a\nb",
            "a\0", "a ", "a.",
        ] {
            assert!(custom(suffix).is_err(), "{suffix:?}");
        }
    }

    #[test]
    fn explicit_encrypted_names() -> anyhow::Result<()> {
        let default = Suffixes::new(None)?;
        for name in ["Private.ryp", "dir/a.b.ryp"] {
            default.check_encrypted_path(name.as_ref())?;
        }
        // The default suffix is the only active one.
        for name in ["Private", "Private.rypt", ".ryp", "..ryp", "dir/...ryp"] {
            assert!(
                default.check_encrypted_path(name.as_ref()).is_err(),
                "{name}"
            );
        }
        Ok(())
    }
}
