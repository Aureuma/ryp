//! Lists a source directory in archive order, by handle and without following links.

use std::ffi::OsStr;
use std::hash::{BuildHasher, RandomState};
use std::ops::Range;
use std::path::{MAIN_SEPARATOR, Path};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail, ensure};
use cap_std::fs::Dir;

use super::Limits;
use super::name::{check, printable};
use crate::platform::{self, FileId, Kind, Stamp};

/// An open directory and its path for messages.
pub struct OpenDir {
    pub dir: Dir,
    pub path: String,
    /// `Stamp::mount` of the directory. Everything in it must have the same.
    pub mount: u64,
}

impl OpenDir {
    fn child_path(&self, name: &str) -> String {
        [self.path.as_str(), &printable(name.as_ref())]
            .join(MAIN_SEPARATOR.encode_utf8(&mut [0; 4]))
    }
}

/// Confirms, after everything in a directory was read, that the directory has not changed since it was
/// listed.
pub struct DirCheck {
    pub dir: Arc<OpenDir>,
    stamp: Stamp,
    /// Set if the stamp may be too coarse to show a change.
    names: Option<(Fingerprint, RandomState)>,
}

impl DirCheck {
    pub fn verify(&self) -> anyhow::Result<()> {
        let OpenDir { dir, path, .. } = &*self.dir;
        let context = || format!("Error reading '{path}'");
        let same_names = match &self.names {
            None => true,
            Some((expected, hasher)) => {
                let mut found = Fingerprint::default();
                for name in platform::names(dir).with_context(context)? {
                    found.add(&name.with_context(context)?, hasher);
                }
                found == *expected
            }
        };
        ensure!(
            same_names && stamp(dir, path)? == self.stamp,
            "'{path}' changed while ryp read it. Try again when no program writes to it"
        );
        Ok(())
    }
}

/// Identifies a set of names without keeping them. The order does not matter, and the key of the hash is
/// random.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Fingerprint {
    count: u64,
    sum: u64,
}

impl Fingerprint {
    fn add(&mut self, name: &OsStr, hasher: &RandomState) {
        self.count += 1;
        self.sum = self.sum.wrapping_add(hasher.hash_one(name));
    }
}

pub enum WalkEvent {
    Enter {
        name: String,
    },
    /// A name that was a regular file when listed. It is not open yet.
    File {
        parent: Arc<OpenDir>,
        name: String,
    },
    Leave(DirCheck),
    /// The last event, with the check of the root.
    End(DirCheck),
}

pub struct Walker {
    /// The directories from the root to the current one.
    stack: Vec<Frame>,
    limits: Limits,
    /// Names listed so far.
    entries: u64,
    /// What is left of `Limits::pending_bytes`.
    memory: usize,
    stage_parent: Option<FileId>,
    hasher: RandomState,
}

struct Frame {
    dir: Arc<OpenDir>,
    stamp: Stamp,
    /// Length of the path relative to the root.
    path_bytes: usize,
    names: Names,
    next: usize,
    fingerprint: Option<Fingerprint>,
}

impl Frame {
    /// Memory of a frame without its names.
    fn size(dir: &OpenDir) -> usize {
        size_of::<Frame>() + size_of::<OpenDir>() + dir.path.capacity()
    }
}

/// Names of one directory in one buffer.
#[derive(Default)]
struct Names {
    text: String,
    spans: Vec<Range<usize>>,
}

impl Names {
    fn size(&self) -> usize {
        self.text.capacity() + self.spans.capacity() * size_of::<Range<usize>>()
    }

    /// Adds a name and takes the memory for it from `memory`. Returns false if there is not enough.
    fn push(&mut self, name: &str, memory: &mut usize) -> bool {
        let start = self.text.len();
        let text = growth(start, self.text.capacity(), name.len(), 1, memory);
        let Some(text) = text else { return false };
        self.text.reserve_exact(text);
        let (len, capacity) = (self.spans.len(), self.spans.capacity());
        let Some(spans) = growth(len, capacity, 1, size_of::<Range<usize>>(), memory) else {
            return false;
        };
        self.spans.reserve_exact(spans);
        self.text.push_str(name);
        self.spans.push(start..self.text.len());
        true
    }

    fn sort(&mut self) {
        let text = &self.text;
        self.spans
            .sort_unstable_by(|a, b| text[a.clone()].cmp(&text[b.clone()]));
    }

    /// Whether a sorted list has the same name twice. That happens if a file moves during the listing.
    fn has_duplicates(&self) -> bool {
        self.spans
            .windows(2)
            .any(|pair| self.text[pair[0].clone()] == self.text[pair[1].clone()])
    }
}

/// How many more elements to reserve for `more` new ones: twice as many as now if `memory` allows it.
/// `None` if `memory` does not even allow the new ones.
fn growth(
    len: usize,
    capacity: usize,
    more: usize,
    element: usize,
    memory: &mut usize,
) -> Option<usize> {
    if capacity - len >= more {
        return Some(0);
    }
    [len.max(more), more].into_iter().find_map(|additional| {
        *memory = memory.checked_sub((len + additional - capacity) * element)?;
        Some(additional)
    })
}

impl Walker {
    /// `root` is an open directory, `path` its name for messages. `stage_parent` is the directory of the
    /// output that is being written, which must not be part of the tree.
    pub fn new(
        root: Dir,
        path: &Path,
        limits: Limits,
        stage_parent: Option<FileId>,
    ) -> anyhow::Result<Walker> {
        let path = printable(path.as_os_str());
        let stamp = stamp(&root, &path)?;
        ensure!(stamp.kind == Kind::Directory, "'{path}' is not a folder");
        let root = OpenDir {
            dir: root,
            path,
            mount: stamp.mount,
        };
        let mut walker = Walker {
            stack: vec![],
            limits,
            entries: 0,
            memory: limits.pending_bytes,
            stage_parent,
            hasher: RandomState::new(),
        };
        walker.push(root, stamp.id, 0)?;
        Ok(walker)
    }

    /// Lists a directory and makes it the current one.
    fn push(&mut self, dir: OpenDir, id: FileId, path_bytes: usize) -> anyhow::Result<()> {
        ensure!(
            self.stage_parent != Some(id),
            "The output is inside the folder that is encrypted. Choose another place with -o."
        );
        self.memory = self
            .memory
            .checked_sub(Frame::size(&dir))
            .with_context(|| self.memory_error(&dir))?;
        // A directory in the cloud can change once because it is listed.
        for _ in 0..3 {
            let before = stamp(&dir.dir, &dir.path)?;
            let started = SystemTime::now();
            let (names, fingerprint) = self.list(&dir, path_bytes)?;
            if stamp(&dir.dir, &dir.path)? == before && !names.has_duplicates() {
                self.entries += names.spans.len() as u64;
                self.stack.push(Frame {
                    dir: Arc::new(dir),
                    stamp: before,
                    path_bytes,
                    names,
                    next: 0,
                    fingerprint: is_recent(before.modified, started).then_some(fingerprint),
                });
                return Ok(());
            }
            self.memory += names.size();
        }
        bail!(
            "'{}' changes while ryp reads it. Try again when no program writes to it",
            dir.path
        )
    }

    /// Reads, checks and sorts the names in a directory.
    fn list(&mut self, dir: &OpenDir, path_bytes: usize) -> anyhow::Result<(Names, Fingerprint)> {
        let context = || format!("Error reading '{}'", dir.path);
        let limits = self.limits;
        let mut names = Names::default();
        let mut fingerprint = Fingerprint::default();
        for name in platform::names(&dir.dir).with_context(context)? {
            let name = name.with_context(context)?;
            fingerprint.add(&name, &self.hasher);
            let text = name.to_str().with_context(|| {
                let name = printable(&name);
                format!("The name '{name}' in '{}' is not valid Unicode", dir.path)
            })?;
            ensure!(
                text.len() <= limits.name_bytes,
                "The name '{}' in '{}' is longer than {} bytes",
                printable(&name),
                dir.path,
                limits.name_bytes
            );
            check(text).with_context(context)?;
            ensure!(
                child_path_bytes(path_bytes, text) <= limits.path_bytes,
                "The path of '{}' in '{}' is longer than {} bytes",
                printable(&name),
                dir.path,
                limits.path_bytes
            );
            ensure!(
                self.entries + fingerprint.count <= limits.entries,
                "The folder has more than {} files and subfolders",
                limits.entries
            );
            if !names.push(text, &mut self.memory) {
                bail!(self.memory_error(dir));
            }
        }
        names.sort();
        Ok((names, fingerprint))
    }

    fn memory_error(&self, dir: &OpenDir) -> String {
        format!(
            "'{}' has too many names. ryp keeps at most {} bytes of names in memory",
            dir.path, self.limits.pending_bytes
        )
    }

    fn step(&mut self) -> anyhow::Result<WalkEvent> {
        let frame = self.stack.last_mut().expect("the iterator has not ended");
        let Some(span) = frame.names.spans.get(frame.next) else {
            return Ok(self.leave());
        };
        frame.next += 1;
        let name = &frame.names.text[span.clone()];
        let path = || frame.dir.child_path(name);
        let stamp = platform::stamp_child(&frame.dir.dir, name.as_ref())
            .with_context(|| format!("Error reading '{}'", path()))?;
        match stamp.kind {
            Kind::Link => bail!("'{}' is a link. ryp does not encrypt links", path()),
            Kind::Special => bail!("'{}' is not a regular file or folder", path()),
            Kind::File => {
                ensure!(stamp.mount == frame.dir.mount, other_mount(&path()));
                Ok(WalkEvent::File {
                    parent: frame.dir.clone(),
                    name: name.to_owned(),
                })
            }
            Kind::Directory => {
                let name = name.to_owned();
                self.enter(&name)?;
                Ok(WalkEvent::Enter { name })
            }
        }
    }

    fn enter(&mut self, name: &str) -> anyhow::Result<()> {
        let depth = self.stack.len();
        let parent = self.stack.last().expect("the root is open");
        let path = parent.dir.child_path(name);
        ensure!(
            depth <= self.limits.depth,
            "'{path}' is more than {} levels deep",
            self.limits.depth
        );
        let dir = platform::open_child_dir(&parent.dir.dir, name.as_ref())
            .with_context(|| format!("Error opening '{path}'"))?;
        let path_bytes = child_path_bytes(parent.path_bytes, name);
        // The name can mean something else since its kind was checked, so check the open directory.
        let stamp = stamp(&dir, &path)?;
        ensure!(stamp.mount == parent.dir.mount, other_mount(&path));
        ensure!(
            self.stack.iter().all(|frame| frame.stamp.id != stamp.id),
            "'{path}' contains itself"
        );
        let mount = stamp.mount;
        self.push(OpenDir { dir, path, mount }, stamp.id, path_bytes)
    }

    fn leave(&mut self) -> WalkEvent {
        let frame = self.stack.pop().expect("the current directory");
        self.memory += Frame::size(&frame.dir) + frame.names.size();
        let check = DirCheck {
            dir: frame.dir,
            stamp: frame.stamp,
            names: frame.fingerprint.map(|names| (names, self.hasher.clone())),
        };
        if self.stack.is_empty() {
            WalkEvent::End(check)
        } else {
            WalkEvent::Leave(check)
        }
    }
}

impl Iterator for Walker {
    type Item = anyhow::Result<WalkEvent>;

    /// Ends after `End` or after the first error.
    fn next(&mut self) -> Option<Self::Item> {
        if self.stack.is_empty() {
            return None;
        }
        let event = crate::cancel::check().and_then(|()| self.step());
        if event.is_err() {
            self.stack.clear();
        }
        Some(event)
    }
}

fn stamp(dir: &Dir, path: &str) -> anyhow::Result<Stamp> {
    platform::stamp_dir(dir).with_context(|| format!("Error reading '{path}'"))
}

/// Length of the path of a child relative to the root. The path of the root itself is empty.
fn child_path_bytes(parent: usize, name: &str) -> usize {
    let separator = usize::from(parent > 0);
    parent + separator + name.len()
}

/// Whether a change after `now` could leave the modification time as it is. FAT counts in steps of two
/// seconds.
fn is_recent(modified: (i64, u32), now: SystemTime) -> bool {
    let now = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |now| now.as_secs() as i64);
    modified.0 + 2 >= now
}

fn other_mount(path: &str) -> String {
    format!("'{path}' is on another disk or mount. Encrypt it separately")
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::ErrorKind;
    use std::time::Duration;

    use cap_std::ambient_authority;

    use super::super::LIMITS;
    use super::*;

    fn walker(path: &Path, limits: Limits) -> anyhow::Result<Walker> {
        let root = Dir::open_ambient_dir(path, ambient_authority()).unwrap();
        Walker::new(root, Path::new("root"), limits, None)
    }

    /// Walks and verifies everything. `>` enters, `<` leaves and `.` ends.
    fn walk(path: &Path, limits: Limits) -> anyhow::Result<Vec<String>> {
        walker(path, limits)?
            .map(|event| {
                Ok(match event? {
                    WalkEvent::Enter { name } => format!(">{name}"),
                    WalkEvent::File { name, .. } => name,
                    WalkEvent::Leave(check) => {
                        check.verify()?;
                        "<".into()
                    }
                    WalkEvent::End(check) => {
                        check.verify()?;
                        ".".into()
                    }
                })
            })
            .collect()
    }

    fn error(path: &Path, limits: Limits) -> String {
        format!("{:#}", walk(path, limits).unwrap_err())
    }

    /// The check of the root of a directory with one file, and whether the names are compared.
    fn root_check(path: &Path) -> (DirCheck, bool) {
        let Some(Ok(WalkEvent::End(check))) = walker(path, LIMITS).unwrap().last() else {
            panic!("no end");
        };
        let compares_names = check.names.is_some();
        (check, compares_names)
    }

    #[test]
    fn events_are_sorted_by_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path();
        for dir in ["b", "b/empty", "a-", "\u{e9}"] {
            fs::create_dir(path.join(dir)).unwrap();
        }
        for file in ["a", "a.txt", ".dot", "Z", "b/2", "b/10", "y", "\u{1f600}"] {
            fs::write(path.join(file), file).unwrap();
        }
        let expected = [
            ".dot",
            "Z",
            "a",
            ">a-",
            "<",
            "a.txt",
            ">b",
            "10",
            "2",
            ">empty",
            "<",
            "<",
            "y",
            ">\u{e9}",
            "<",
            "\u{1f600}",
            ".",
        ];
        assert_eq!(walk(path, LIMITS).unwrap(), expected);
    }

    #[test]
    fn an_empty_root_only_ends() {
        let temp = tempfile::tempdir().unwrap();
        let mut walker = walker(temp.path(), LIMITS).unwrap();
        assert!(matches!(walker.next(), Some(Ok(WalkEvent::End(_)))));
        assert!(walker.next().is_none());
        assert_eq!(walker.memory, LIMITS.pending_bytes);
    }

    #[test]
    fn files_carry_their_parent() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir(temp.path().join("sub")).unwrap();
        fs::write(temp.path().join("sub/file"), "abc").unwrap();
        let (parent, name) = walker(temp.path(), LIMITS)
            .unwrap()
            .find_map(|event| match event.unwrap() {
                WalkEvent::File { parent, name } => Some((parent, name)),
                _ => None,
            })
            .unwrap();
        assert_eq!(parent.path, format!("root{MAIN_SEPARATOR}sub"));
        let file = platform::open_child_file(&parent.dir, name.as_ref()).unwrap();
        assert_eq!(platform::stamp_file(&file).unwrap().len, 3);
    }

    #[test]
    fn deep_trees() {
        platform::raise_handle_limit();
        let temp = tempfile::tempdir().unwrap();
        let mut dir = Dir::open_ambient_dir(temp.path(), ambient_authority()).unwrap();
        // The path of the last directory is longer than any system allows, but not than the format does.
        let name = "d".repeat(100);
        let mut levels = 0;
        while levels < LIMITS.depth {
            match platform::create_private_dir(&dir, name.as_ref()) {
                Ok(child) => dir = child,
                // AppArmor limits paths in containers to 8192 bytes, even with handles.
                Err(error) if error.kind() == ErrorKind::InvalidFilename => {
                    eprintln!("this system only allows {levels} levels");
                    break;
                }
                Err(error) => panic!("{error}"),
            }
            levels += 1;
        }
        let events = walk(temp.path(), LIMITS).unwrap();
        assert_eq!(events.len(), 2 * levels + 1);
        assert_eq!(events[levels - 1], format!(">{name}"));
        assert_eq!(events[levels], "<");

        let limits = |depth, path_bytes| Limits {
            depth,
            path_bytes,
            ..LIMITS
        };
        let path_bytes = levels * 101 - 1;
        walk(temp.path(), limits(levels, path_bytes)).unwrap();
        let message = error(temp.path(), limits(levels - 1, path_bytes));
        assert!(message.contains("levels deep"), "{message}");
        let message = error(temp.path(), limits(levels, path_bytes - 1));
        assert!(message.contains("The path of"), "{message}");
    }

    #[test]
    fn limits_of_names() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("four"), "").unwrap();
        fs::write(temp.path().join("five5"), "").unwrap();
        let limits = |name_bytes, entries| Limits {
            name_bytes,
            entries,
            ..LIMITS
        };
        assert_eq!(walk(temp.path(), limits(5, 2)).unwrap().len(), 3);
        assert!(error(temp.path(), limits(4, 2)).contains("longer than 4 bytes"));
        assert!(error(temp.path(), limits(5, 1)).contains("more than 1 files"));
    }

    #[test]
    fn entries_are_counted_in_all_directories() {
        let temp = tempfile::tempdir().unwrap();
        for dir in ["a", "b"] {
            fs::create_dir(temp.path().join(dir)).unwrap();
            fs::write(temp.path().join(dir).join("file"), "").unwrap();
        }
        let limits = |entries| Limits { entries, ..LIMITS };
        walk(temp.path(), limits(4)).unwrap();
        assert!(error(temp.path(), limits(3)).contains("more than 3 files"));
    }

    #[test]
    fn wide_trees_need_memory_only_while_they_are_open() {
        let temp = tempfile::tempdir().unwrap();
        for dir in ["a", "b", "c"] {
            fs::create_dir(temp.path().join(dir)).unwrap();
            for i in 0..1000 {
                fs::write(temp.path().join(dir).join(format!("{i:0100}")), "").unwrap();
            }
        }
        let limits = |pending_bytes| Limits {
            pending_bytes,
            ..LIMITS
        };
        // One directory needs 116,000 bytes, and all of them do not fit.
        assert_eq!(walk(temp.path(), limits(120_000)).unwrap().len(), 3007);
        assert!(error(temp.path(), limits(100_000)).contains("too many names"));
        assert!(walker(temp.path(), limits(10)).is_err());

        let mut walker = walker(temp.path(), limits(120_000)).unwrap();
        while let Some(event) = walker.next() {
            event.unwrap();
            let used: usize = walker
                .stack
                .iter()
                .map(|frame| Frame::size(&frame.dir) + frame.names.size())
                .sum();
            assert_eq!(walker.memory + used, 120_000);
        }
    }

    #[test]
    fn changes_are_found() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("dir");
        fs::create_dir(&path).unwrap();
        fs::write(path.join("a"), "").unwrap();

        let (check, _) = root_check(&path);
        check.verify().unwrap();
        fs::write(path.join("b"), "").unwrap();
        assert!(check.verify().is_err());

        let (check, _) = root_check(&path);
        fs::remove_file(path.join("b")).unwrap();
        let message = check.verify().unwrap_err().to_string();
        assert!(message.contains("'root' changed"), "{message}");

        // The content of a file is not part of its directory.
        let (check, _) = root_check(&path);
        fs::write(path.join("a"), "changed").unwrap();
        check.verify().unwrap();
    }

    #[test]
    fn names_are_compared_if_the_stamp_is_recent() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("a"), "").unwrap();
        let (mut check, compares_names) = root_check(temp.path());
        assert!(compares_names);
        // Simulates a filesystem whose times do not show the change.
        fs::rename(temp.path().join("a"), temp.path().join("b")).unwrap();
        check.stamp = platform::stamp_dir(&check.dir.dir).unwrap();
        assert!(check.verify().is_err());
        fs::rename(temp.path().join("b"), temp.path().join("a")).unwrap();
        check.stamp = platform::stamp_dir(&check.dir.dir).unwrap();
        check.verify().unwrap();

        let now = UNIX_EPOCH + Duration::from_secs(100);
        assert!(is_recent((99, 0), now) && is_recent((98, 0), now) && is_recent((101, 0), now));
        assert!(!is_recent((97, 999_999_999), now));
    }

    #[test]
    fn mounts_and_cycles() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir(temp.path().join("dir")).unwrap();
        fs::write(temp.path().join("dir/file"), "").unwrap();
        // No test may mount or link directories, so change what the walker knows about the root.
        let mut other_mount = walker(temp.path(), LIMITS).unwrap();
        Arc::get_mut(&mut other_mount.stack[0].dir).unwrap().mount ^= 1;
        let message = other_mount.next().unwrap().err().unwrap().to_string();
        assert!(message.contains("another disk or mount"), "{message}");
        assert!(other_mount.next().is_none());

        let mut cycle = walker(temp.path(), LIMITS).unwrap();
        let root = &mut cycle.stack[0];
        root.stamp.id = platform::stamp_child(&root.dir.dir, "dir".as_ref())
            .unwrap()
            .id;
        let message = cycle.next().unwrap().err().unwrap().to_string();
        assert!(message.contains("contains itself"), "{message}");
    }

    #[test]
    fn the_output_must_not_be_in_the_tree() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir(temp.path().join("dir")).unwrap();
        let open = |path: &Path| Dir::open_ambient_dir(path, ambient_authority()).unwrap();
        let walk = |stage_parent: &Path| {
            let id = platform::stamp_dir(&open(stage_parent)).unwrap().id;
            Walker::new(open(temp.path()), Path::new("root"), LIMITS, Some(id))?
                .collect::<anyhow::Result<Vec<_>>>()
        };
        for inside in [temp.path(), &temp.path().join("dir")] {
            let message = walk(inside).err().unwrap().to_string();
            assert!(message.contains("The output is inside"), "{message}");
        }
        walk(temp.path().parent().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn links_and_special_files_are_rejected() {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("dir");
        fs::create_dir(&path).unwrap();
        for target in ["missing", "/", "."] {
            symlink(target, path.join("bad")).unwrap();
            let message = error(temp.path(), LIMITS);
            assert!(message.contains("bad' is a link"), "{message}");
            fs::remove_file(path.join("bad")).unwrap();
        }
        let _socket = UnixListener::bind(path.join("bad")).unwrap();
        let message = error(temp.path(), LIMITS);
        assert!(message.contains("bad' is not a regular file"), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn names_that_are_not_portable_are_rejected() {
        use std::os::unix::ffi::OsStrExt;

        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("a:b"), "").unwrap();
        assert!(error(temp.path(), LIMITS).contains("a:b"));
        fs::remove_file(temp.path().join("a:b")).unwrap();

        if fs::write(temp.path().join(OsStr::from_bytes(b"a\xffb")), "").is_err() {
            eprintln!("skipped: this filesystem only has Unicode names");
            return;
        }
        let message = error(temp.path(), LIMITS);
        assert!(message.contains("is not valid Unicode"), "{message}");
        assert!(message.is_ascii(), "{message}");
    }
}
