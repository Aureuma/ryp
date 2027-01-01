//! Directory payloads: a depth-first sequence of records inside the encrypted stream. INTERNALS.md
//! specifies the format.
//!
//! `walk` lists a source directory, `encode` turns it into record bytes, `decode` parses record bytes
//! into calls of a `TreeSink`, and `restore` is the sink that writes files.

pub mod decode;
pub mod encode;
pub mod name;
pub mod policy;
mod pool;
mod prepare;
pub mod records;
pub mod restore;
pub mod walk;
mod window;

/// First bytes of a directory payload: the magic and version 1.
pub const PREFIX: &[u8; 5] = b"RYPD\x01";

pub const TAG_END: u8 = 0;
pub const TAG_ENTER: u8 = 1;
pub const TAG_FILE: u8 = 2;
pub const TAG_LEAVE: u8 = 3;

/// Limits of format version 1, checked when writing and when reading.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub name_bytes: usize,
    /// Directory levels beneath the root.
    pub depth: usize,
    /// Bytes of a path relative to the root, with one byte per separator.
    pub path_bytes: usize,
    pub entries: u64,
    /// Capacity of names and bookkeeping held at one time by all open directories.
    pub pending_bytes: usize,
}

pub const LIMITS: Limits = Limits {
    name_bytes: 1024,
    depth: 256,
    path_bytes: 32 * 1024,
    entries: 10_000_000,
    pending_bytes: 128 * 1024 * 1024,
};

/// What a tree contains. The root itself is not counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeStats {
    pub files: u64,
    pub directories: u64,
    /// Sum of the file sizes.
    pub bytes: u64,
}

/// Receives the entries of a valid tree in order. The decoder has checked names, order, nesting and
/// lengths. Each name is one component inside the directory that is currently open.
pub trait TreeSink: Send {
    fn enter(&mut self, name: &str) -> anyhow::Result<()>;
    /// Starts a file. Exactly `size` bytes of `data` and one `end_file` follow.
    fn file(&mut self, name: &str, size: u64) -> anyhow::Result<()>;
    fn data(&mut self, data: &[u8]) -> anyhow::Result<()>;
    fn end_file(&mut self) -> anyhow::Result<()>;
    fn leave(&mut self) -> anyhow::Result<()>;
    /// Called once after the end record and the authenticated end of the stream. When it returns, all
    /// writes are done and checked, all threads are joined and all handles are closed.
    fn finish(&mut self) -> anyhow::Result<()>;
}

/// Sink of `--verify`: the decoder does all the checks.
pub struct Discard;

impl TreeSink for Discard {
    fn enter(&mut self, _name: &str) -> anyhow::Result<()> {
        Ok(())
    }
    fn file(&mut self, _name: &str, _size: u64) -> anyhow::Result<()> {
        Ok(())
    }
    fn data(&mut self, _data: &[u8]) -> anyhow::Result<()> {
        Ok(())
    }
    fn end_file(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn leave(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn finish(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A smaller limit would refuse archives that exist, and a larger one would make archives that older
    /// versions refuse.
    #[test]
    fn the_limits_belong_to_the_format() {
        let Limits {
            name_bytes,
            depth,
            path_bytes,
            entries,
            pending_bytes,
        } = LIMITS;
        assert_eq!((name_bytes, depth, path_bytes), (1024, 256, 32_768));
        assert_eq!((entries, pending_bytes), (10_000_000, 134_217_728));
    }
}
