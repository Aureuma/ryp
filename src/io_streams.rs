use anyhow::{Context, ensure};
use cap_std::fs::File;
use std::fs::{self, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use crate::platform::{self, FileId, Kind, Stamp};
use crate::tree::name::printable;
use crate::util;
use crate::{Reader, ReaderFactory, Writer, WriterFactory};

pub enum InputStream {
    // Real file (assume we can delete it, get its size, etc).
    File { path: PathBuf },
    // File-like object in the filesystem. No assumptions except that we can open it for reading.
    FileStream { path: PathBuf },
    // Process stdin
    Stdin { open_stdin: ReaderFactory },
}

impl InputStream {
    pub fn path(&self) -> &Path {
        match &self {
            InputStream::File { path, .. } | InputStream::FileStream { path } => path,
            InputStream::Stdin { .. } => "(stdin)".as_ref(),
        }
    }

    // Open the file/stream and return corresponding Reader stream, plus file size if available.
    // Note, this consumes the InputStream due to Reader in Stdin variant not being cloneable.
    pub fn open(self, force: bool) -> anyhow::Result<(Reader, Option<u64>)> {
        match self {
            InputStream::File { path } => {
                let (file, metadata) = open_real_file(&path, force)?;
                Ok((Box::new(file), Some(metadata.len())))
            }
            InputStream::FileStream { path } => {
                let (stream, metadata) = open_file(&path)?;

                // NOTE: File-like streams report their file size as 0; we return None instead.
                let filesize = Some(metadata.len()).filter(|&len| len > 0);
                Ok((Box::new(stream), filesize))
            }
            InputStream::Stdin { open_stdin } => {
                let stream = open_stdin()?;
                Ok((stream, None))
            }
        }
    }

    /// Also returns the original if it is a real file, which can then be deleted.
    pub fn open_original(
        self,
        force: bool,
    ) -> anyhow::Result<(Reader, Option<u64>, Option<Original>)> {
        let InputStream::File { path } = self else {
            let (reader, filesize) = self.open(force)?;
            return Ok((reader, filesize, None));
        };
        let (file, metadata) = open_real_file(&path, force)?;
        let mut file = File::from_std(file);
        let original = Original::new(path, &mut file)?;
        Ok((Box::new(file), Some(metadata.len()), Some(original)))
    }
}

fn open_file(path: &Path) -> anyhow::Result<(fs::File, Metadata)> {
    let file = fs::File::open(path).with_context(|| format!("Error opening '{}'", show(path)))?;

    let metadata = fs::symlink_metadata(path)?;
    ensure!(!metadata.is_dir(), "Can't encrypt/decrypt a directory.");

    Ok((file, metadata))
}

/// Without `force`, checks that this is a real file, not a symlink or a hardlink.
fn open_real_file(path: &Path, force: bool) -> anyhow::Result<(fs::File, Metadata)> {
    let (file, metadata) = open_file(path)?;
    if !force {
        let file_type = metadata.file_type();
        ensure!(
            !file_type.is_symlink(),
            "Can't encrypt/decrypt a symlink. Use streaming mode (-s) or force (-f) to override."
        );
        ensure!(
            util::num_hardlinks(&metadata) == 1,
            "Can't encrypt/decrypt a file with hard links. Use streaming mode (-s) or force (-f) to override."
        );
        ensure!(
            file_type.is_file(),
            "Can't encrypt/decrypt non-regular file. Use streaming mode (-s) or force (-f) to override."
        );
    }
    Ok((file, metadata))
}

/// An input that may be deleted after its job, but only while it is the file that was read.
pub struct Original {
    path: PathBuf,
    /// What the name led to when the file was opened. This is a link if `--force` allowed that.
    named: Stamp,
    /// The content that was read, or `None` if it changed all the time, and a handle to look at it again.
    content: Option<Stamp>,
    file: Option<File>,
    can_block: bool,
}

impl Original {
    fn new(path: PathBuf, file: &mut File) -> anyhow::Result<Original> {
        let context = || format!("Error reading '{}'", show(&path));
        let content = platform::settled_stamp(file).with_context(context)?;
        let named = stamp_path(&path).with_context(context)?;
        let kind = platform::stamp_file(file).with_context(context)?.kind;
        let file = file.try_clone().with_context(context)?;
        Ok(Original {
            named,
            content,
            file: Some(file),
            can_block: kind != Kind::File,
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether reading can wait for another program, as with a named pipe.
    pub fn can_block(&self) -> bool {
        self.can_block
    }

    /// Whether the content stayed the same until now. Closes the file, because a batch can be long.
    pub fn is_unchanged(&mut self) -> anyhow::Result<bool> {
        let file = self.file.take().expect("this is asked once");
        let now = platform::stamp_file(&file)
            .with_context(|| format!("Error reading '{}'", show(&self.path)))?;
        Ok(Some(now) == self.content && (self.named.kind == Kind::Link || self.named == now))
    }

    /// Deletes the original once its output is safely on the disk. If something else has either name now,
    /// or if the content is not the one that was read or written, it stays. `deleted` has the originals
    /// that are gone already.
    pub fn delete(self, output: &Saved, deleted: &mut Vec<FileId>) -> anyhow::Result<()> {
        let context = || format!("'{}' was not deleted", show(&self.path));
        let is_ours = fs::File::open(&output.path)
            .map(File::from_std)
            .and_then(|file| {
                let now = platform::stamp_file(&file)?;
                platform::sync_drive(&file)?;
                let known = |stamp: &Stamp| (stamp.id, stamp.len, stamp.modified);
                Ok(known(&now) == known(&output.stamp))
            })
            .with_context(|| format!("Error reading '{}'", show(&output.path)))
            .with_context(context)?;
        ensure!(
            is_ours,
            "'{}' was not deleted, because another program changed '{}'",
            show(&self.path),
            show(&output.path)
        );
        let mut now = stamp_path(&self.path).with_context(context)?;
        if deleted.contains(&now.id) {
            // It was another name of this file, and its deletion counts as a change.
            now.changed = self.named.changed;
        }
        let unchanged = now == self.named;
        ensure!(
            unchanged,
            "'{}' was not deleted, because it has changed since it was read",
            show(&self.path)
        );
        fs::remove_file(&self.path)
            .with_context(|| format!("Error deleting '{}'", show(&self.path)))?;
        deleted.push(self.named.id);
        Ok(())
    }
}

/// A published output, to recognize it later.
pub struct Saved {
    pub path: PathBuf,
    pub stamp: Stamp,
}

fn stamp_path(path: &Path) -> io::Result<Stamp> {
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    platform::stamp_child(&platform::open_parent(path)?, name)
}

fn show(path: &Path) -> String {
    printable(path.as_os_str())
}

impl std::fmt::Debug for InputStream {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> Result<(), std::fmt::Error> {
        match &self {
            InputStream::File { path } => {
                write!(f, "InputStream::File({})", path.to_string_lossy())
            }
            InputStream::FileStream { path } => {
                write!(f, "InputStream::FileStream({})", path.to_string_lossy())
            }
            InputStream::Stdin { .. } => write!(f, "InputStream::Stdin"),
        }
    }
}

pub enum OutputStream {
    // Real file created by us (assume we can delete it, etc)
    File { path: PathBuf, private: bool },
    // Process stdout
    Stdout { open_stdout: WriterFactory },
}

impl OutputStream {
    pub fn path(&self) -> &Path {
        match &self {
            OutputStream::File { path, .. } => path,
            OutputStream::Stdout { .. } => "(stdout)".as_ref(),
        }
    }

    pub fn open(self, force: bool) -> anyhow::Result<Writer> {
        match self {
            OutputStream::File { path, private } => {
                #[cfg(not(unix))]
                let _ = private;
                let mut open_opts = OpenOptions::new();
                open_opts.write(true);
                #[cfg(unix)]
                if private {
                    use std::os::unix::fs::OpenOptionsExt;
                    open_opts.mode(0o600);
                }

                if !force {
                    // Make sure we don't overwrite existing files
                    open_opts.create_new(true);
                } else {
                    open_opts.truncate(true);
                    open_opts.create(true);
                }

                let file = open_opts
                    .open(&path)
                    .with_context(|| format!("Error creating '{}'", show(&path)))?;

                #[cfg(unix)]
                if private {
                    use std::os::unix::fs::PermissionsExt;
                    file.set_permissions(fs::Permissions::from_mode(0o600))
                        .with_context(|| format!("Error creating '{}'", show(&path)))?;
                }

                Ok(Box::new(file))
            }
            OutputStream::Stdout { open_stdout } => open_stdout(),
        }
    }

    pub fn open_with_cleanup_cb(
        self,
        force: bool,
    ) -> anyhow::Result<(Writer, Option<impl FnOnce() -> anyhow::Result<()>>)> {
        let cleanup_cb_opt = match &self {
            OutputStream::File { path, .. } => {
                let path = path.clone();
                Some(move || {
                    let res = fs::remove_file(&path)
                        .with_context(|| format!("Error deleting '{}'", show(&path)));
                    // Ignore error if forced.
                    if !force {
                        res?
                    }
                    Ok(())
                })
            }
            OutputStream::Stdout { .. } => None,
        };

        Ok((self.open(force)?, cleanup_cb_opt))
    }
}

impl std::fmt::Debug for OutputStream {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> Result<(), std::fmt::Error> {
        match &self {
            OutputStream::File { path, .. } => {
                write!(f, "OutputStream::File({})", show(path))
            }
            OutputStream::Stdout { .. } => write!(f, "OutputStream::Stdout"),
        }
    }
}
