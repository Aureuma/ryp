//! Opens one source file and checks that it is what the walker listed and does not change.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read};
use std::ops::Deref;
use std::time::{Duration, Instant};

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
        let opened = platform::settled_stamp(&mut file).with_context(|| {
            format!("Error reading '{path}'. If it is in the cloud, download the folder first")
        })?;
        let opened = opened.with_context(|| {
            format!("'{path}' changes all the time. Try again when nothing writes to it.")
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

    fn read_whole(&mut self) -> anyhow::Result<Slab> {
        let len = self.opened.len as usize;
        let mut slab = Slab(vec![0; len]);
        let mut filled = 0;
        while filled < len {
            filled += self.read(&mut slab.0[filled..])?;
        }
        self.check_end()?;
        Ok(slab)
    }

    fn check_end(&mut self) -> anyhow::Result<()> {
        let reading = || format!("Error reading '{}'", self.path);
        let more = self
            .file
            .by_ref()
            .take(1)
            .read_to_end(&mut Vec::new())
            .with_context(reading)?;
        ensure!(more == 0, self.changed());
        self.check_unchanged()
    }

    fn check_unchanged(&self) -> anyhow::Result<()> {
        let now = platform::stamp_file(&self.file)
            .with_context(|| format!("Error reading '{}'", self.path))?;
        ensure!(now == self.opened, self.changed());
        Ok(())
    }

    fn changed(&self) -> String {
        format!(
            "'{}' changed while it was read. Try again when nothing writes to it.",
            self.path
        )
    }

    /// Whether the file has data besides its content, which the archive does not keep. If the system cannot
    /// tell, a warning for nothing is better than none for lost data.
    fn has_extra_streams(&self) -> bool {
        platform::has_extra_streams(&self.file).unwrap_or(true)
    }
}

/// Large files that were read and are checked once more later. macOS changes the times of a file when a
/// write ends, so a large write that is still running after the last read does not show yet. Linux
/// changes them when a write starts. Smaller files showed no such case in many thousand tries.
#[derive(Default)]
pub struct Recheck(VecDeque<(SourceFile, Instant)>);

impl Recheck {
    /// Every waiting file needs a handle.
    const MAX_FILES: usize = 4;

    pub fn add(&mut self, file: SourceFile) -> anyhow::Result<()> {
        if cfg!(target_os = "linux") || file.opened.len <= 4 << 20 {
            return Ok(());
        }
        // The time that a write of the whole file can take, with a margin.
        let wait = Duration::from_millis(20 + (file.opened.len >> 20).min(80));
        self.0.push_back((file, Instant::now() + wait));
        self.check(Self::MAX_FILES)
    }

    /// Checks files until at most `keep` are left, and all whose time has come.
    pub fn check(&mut self, keep: usize) -> anyhow::Result<()> {
        while let Some((_, due)) = self.0.front() {
            let wait = due.saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                if self.0.len() <= keep {
                    break;
                }
                std::thread::sleep(wait);
            }
            let (file, _) = self.0.pop_front().expect("there is a first one");
            file.check_unchanged()?;
        }
        Ok(())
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
    Ok((Prepared::Small(file.read_whole()?), extra))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Duration;

    use cap_std::ambient_authority;
    use cap_std::fs::Dir;

    use super::*;

    fn open(directory: &std::path::Path) -> SourceFile {
        let dir = Dir::open_ambient_dir(directory, ambient_authority()).unwrap();
        let mount = platform::stamp_dir(&dir).unwrap().mount;
        let parent = OpenDir {
            dir,
            path: "Tree".into(),
            mount,
        };
        SourceFile::open(&parent, "file").unwrap()
    }

    #[test]
    fn a_change_between_opening_and_the_last_read_is_found() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("file");
        for (new, message) in [
            ("other", "changed while it was read"),
            ("longer", "changed while it was read"),
            ("cut", "became shorter"),
            ("first", ""),
        ] {
            fs::write(&path, "first").unwrap();
            let mut file = open(temp.path());
            if new == "first" {
                assert_eq!(&*file.read_whole().unwrap(), b"first");
                continue;
            }
            fs::write(&path, new).unwrap();
            let error = file.read_whole().err().expect(new);
            assert!(error.to_string().contains(message), "{error}");
        }
    }

    #[test]
    fn a_large_file_is_checked_again_later() {
        if cfg!(target_os = "linux") {
            return; // There is no second check.
        }
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("file");
        for changes in [false, true] {
            fs::write(&path, vec![1; 5 << 20]).unwrap();
            let mut recheck = Recheck::default();
            for _ in 0..2 * Recheck::MAX_FILES {
                recheck.add(open(temp.path())).unwrap();
                assert!(recheck.0.len() <= Recheck::MAX_FILES);
            }
            if changes {
                fs::write(&path, vec![2; 5 << 20]).unwrap();
            }
            let start = Instant::now();
            assert_eq!(recheck.check(0).is_err(), changes);
            assert!(start.elapsed() < Duration::from_secs(5));
        }
    }
}
