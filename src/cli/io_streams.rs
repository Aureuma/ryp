use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure};
use getopts::Matches;

use crate::cli::{CryptDirection, DEFAULT_FILE_SUFFIX, LEGACY_FILE_SUFFIX};
use crate::commands::{Destination, Job, Source};
use crate::io_streams::{InputStream, OutputStream};
use crate::{ReaderFactory, WriterFactory};

pub(super) fn get_input_output_streams(
    matches: &Matches,
    crypt_direction: CryptDirection,
    force: bool,
    open_stdin: ReaderFactory,
    open_stdout: WriterFactory,
) -> anyhow::Result<Vec<Job>> {
    if let Some(suffix) = matches.opt_str("S") {
        let suffix = suffix.strip_prefix('.').unwrap_or(&suffix);
        ensure!(!suffix.is_empty(), "suffix can't be empty");
    }
    let stream_mode = matches.opt_present("s") || matches.free.is_empty() || matches.free == ["-"];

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
            Some(path) => InputStream::FileStream { path: path.into() },
        };

        Ok(vec![Job {
            source: Source::Bytes(input),
            destination: Ok(Destination::Stdout(OutputStream::Stdout { open_stdout })),
        }])
    } else {
        // Regular "file" mode.
        if matches.free.iter().any(|s| s.trim() == "-") {
            bail!(
                "Stdin/stdout designator '-' can only be specified once and no other files can be processed at the same time."
            );
        }

        let extensions = get_encrypted_file_extensions(matches);

        let io_streams: Vec<Job> = matches
            .free
            .iter()
            .map(|input_path| {
                let input_path = PathBuf::from(input_path);
                let output_path = match crypt_direction {
                    CryptDirection::Encrypt => add_extension(&input_path, &extensions, force),
                    CryptDirection::Decrypt => remove_extension(&input_path, &extensions),
                };
                Job {
                    source: Source::Bytes(InputStream::File { path: input_path }),
                    destination: output_path.map(|path| match crypt_direction {
                        CryptDirection::Encrypt => Destination::Encrypted { path },
                        CryptDirection::Decrypt => Destination::Decrypted {
                            path,
                            explicit: false,
                        },
                    }),
                }
            })
            .collect();

        Ok(io_streams)
    }
}

// File extensions (without the leading '.') recognized as encrypted. New files get the first one.
fn get_encrypted_file_extensions(matches: &Matches) -> Vec<OsString> {
    match matches.opt_str("S") {
        Some(suffix) => vec![suffix.strip_prefix('.').unwrap_or(&suffix).into()],
        None => vec![DEFAULT_FILE_SUFFIX.into(), LEGACY_FILE_SUFFIX.into()],
    }
}

fn add_extension(
    input_path: &Path,
    extensions: &[OsString],
    force: bool,
) -> anyhow::Result<PathBuf> {
    let mut new_ext = input_path.extension().unwrap_or_default().to_os_string();
    ensure!(
        force || !extensions.contains(&new_ext),
        "{}: File already has encrypted extension, skipping. Did you mean to decrypt (-d) this file? Use streaming mode (-s) or force (-f) to override.",
        input_path.to_string_lossy()
    );
    if !new_ext.is_empty() {
        new_ext.push(".");
    }
    new_ext.push(&extensions[0]);
    Ok(input_path.with_extension(new_ext))
}

fn remove_extension(input_path: &Path, extensions: &[OsString]) -> anyhow::Result<PathBuf> {
    // --force can't override this check because it's not clear how to adjust the file name.
    ensure!(
        input_path
            .extension()
            .is_some_and(|ext| extensions.iter().any(|e| e == ext)),
        "{}: File doesn't have an encrypted extension, skipping. Did you mean to encrypt (-e) this file? Use streaming mode (-s) to override.",
        input_path.to_string_lossy()
    );
    Ok(input_path.with_extension(""))
}
