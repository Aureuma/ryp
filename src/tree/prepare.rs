//! Opens one source file and checks that it is what the walker listed and does not change.

use std::io::{ErrorKind, Read, Seek};
use std::ops::Deref;

use anyhow::{Context, bail, ensure};
use cap_std::fs::File;

use super::name::printable;
use super::walk::OpenDir;
use crate::platform::{self, Kind, Stamp};

/// Plaintext that is erased when it is dropped.
pub struct Slab(Vec<u8>);

impl Slab {
    pub fn with_capacity(len: usize) -> Slab {
        Slab(Vec::with_capacity(len))
    }

    /// The caller stays within the capacity, so the bytes are never copied to a new place.
    pub fn extend(&mut self, bytes: &[u8]) {
        debug_assert!(self.0.len() + bytes.len() <= self.0.capacity());
        self.0.extend_from_slice(bytes);
    }
}

impl Deref for Slab {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Slab {
    fn drop(&mut self) {
        // Safety: the pointer and the length describe the initialized part of the vector.
        unsafe { libsodium_sys::sodium_memzero(self.0.as_mut_ptr().cast(), self.0.len()) };
    }
}

/// An open file that is read exactly to the length it had when it was opened.
pub struct SourceFile {
    file: File,
    path: String,
    opened: Stamp,
    remaining: u64,
}

pub enum Prepared {
    Small(Slab),
    Large(SourceFile),
}

impl Prepared {
    pub fn len(&self) -> u64 {
        match self {
            Prepared::Small(slab) => slab.len() as u64,
            Prepared::Large(file) => file.opened.len,
        }
    }
}

impl SourceFile {
    fn open(parent: &OpenDir, name: &str) -> anyhow::Result<SourceFile> {
        let path = format!("{}/{}", parent.path, printable(name.as_ref()));
        let mut file = platform::open_child_file(&parent.dir, name.as_ref())
            .with_context(|| format!("Error opening '{path}'"))?;
        let mut stamp = || {
            if platform::is_placeholder(&file)? {
                // Downloads the content, so that this does not look like a change later.
                let _: usize = file.read(&mut [0])?;
                file.rewind()?;
            }
            platform::stamp_file(&file)
        };
        let opened = stamp().with_context(|| {
            format!("Error reading '{path}'. If it is in the cloud, download the folder first")
        })?;
        ensure!(
            opened.kind == Kind::File,
            "'{path}' changed while the folder was read. Try again when nothing writes to it."
        );
        ensure!(
            opened.mount == parent.mount,
            "'{path}' is on another filesystem than its folder"
        );
        Ok(SourceFile {
            file,
            path,
            remaining: opened.len,
            opened,
        })
    }

    /// Fills a part of the buffer. Zero means that the file ended where it should and did not change.
    pub fn read(&mut self, buffer: &mut [u8]) -> anyhow::Result<usize> {
        if self.remaining == 0 {
            self.check_end()?;
            return Ok(0);
        }
        let len = buffer
            .len()
            .min(self.remaining.try_into().unwrap_or(usize::MAX));
        loop {
            match self.file.read(&mut buffer[..len]) {
                Ok(0) => bail!(
                    "'{}' became shorter while it was read. Try again when nothing writes to it.",
                    self.path
                ),
                Ok(read) => {
                    self.remaining -= read as u64;
                    return Ok(read);
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("Error reading '{}'", self.path));
                }
            }
        }
    }

    fn check_end(&mut self) -> anyhow::Result<()> {
        let reading = || format!("Error reading '{}'", self.path);
        let more = self
            .file
            .by_ref()
            .take(1)
            .read_to_end(&mut Vec::new())
            .with_context(reading)?;
        let now = platform::stamp_file(&self.file).with_context(reading)?;
        ensure!(
            more == 0 && now == self.opened,
            "'{}' changed while it was read. Try again when nothing writes to it.",
            self.path
        );
        Ok(())
    }

    /// Whether the file has data besides its content, which the archive does not keep.
    fn has_extra_streams(&self) -> bool {
        platform::has_extra_streams(&self.file)
    }
}

/// Reads a small file as a whole. Returns a large one open. The second value tells whether the file
/// has data that is not kept.
pub fn prepare(parent: &OpenDir, name: &str, small: usize) -> anyhow::Result<(Prepared, bool)> {
    let mut file = SourceFile::open(parent, name)?;
    let extra = file.has_extra_streams();
    if file.opened.len > small as u64 {
        return Ok((Prepared::Large(file), extra));
    }
    let len = file.opened.len as usize;
    let mut slab = Slab(vec![0; len]);
    let mut filled = 0;
    while filled < len {
        filled += file.read(&mut slab.0[filled..])?;
    }
    file.check_end()?;
    Ok((Prepared::Small(slab), extra))
}
