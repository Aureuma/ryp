//! `TreeReader`: the record stream of a directory as a `Read`, for the reader thread of the pipeline.
//!
//! Without workers it walks and reads as it goes. With workers, one walker thread follows the order of
//! the archive and reserves a place for every record, workers open and read small files ahead, and the
//! reader takes the results in order. Both ways give the same bytes.

use std::io::{self, Read};
use std::sync::{Arc, Mutex};
use std::thread::{Builder, JoinHandle};

use super::name::check;
use super::policy::Policy;
use super::pool::Pool;
use super::prepare::{Prepared, Recheck, Slab, SourceFile, prepare};
use super::walk::{DirCheck, OpenDir, WalkEvent, Walker};
use super::window::{Hold, Ticket, Window};
use super::{TreeStats, records};

/// What went into the archive, for the final message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Encoded {
    pub stats: TreeStats,
    /// Files with resource forks or alternate data streams, which are not kept.
    pub files_with_extra_streams: u64,
}

enum Item {
    Enter {
        name: String,
    },
    File {
        name: String,
        content: Prepared,
        extra: bool,
    },
    Leave(DirCheck),
    End(DirCheck),
}

struct Job {
    ticket: Ticket<Item>,
    parent: Arc<OpenDir>,
    name: String,
}

enum Source {
    Inline {
        walker: Walker,
        small: usize,
    },
    Ahead {
        window: Window<Item>,
        walker: Option<JoinHandle<()>>,
    },
}

enum Body {
    None,
    Small {
        slab: Slab,
        position: usize,
        _hold: Option<Hold<Item>>,
    },
    Large {
        file: SourceFile,
        _hold: Option<Hold<Item>>,
    },
}

pub struct TreeReader {
    source: Source,
    record: Vec<u8>,
    position: usize,
    body: Body,
    recheck: Recheck,
    done: bool,
    encoded: Encoded,
    result: Arc<Mutex<Encoded>>,
}

impl TreeReader {
    /// The second value has the counts once the reader has reported its end.
    pub fn new(walker: Walker, policy: Policy) -> io::Result<(TreeReader, Arc<Mutex<Encoded>>)> {
        let source = if policy.workers == 0 {
            Source::Inline {
                walker,
                small: policy.small_file,
            }
        } else {
            let window = Window::new(policy.credits);
            let shared = window.clone();
            let walker = Builder::new()
                .name("folder walker".into())
                .spawn(move || walk_ahead(walker, &shared, policy))?;
            Source::Ahead {
                window,
                walker: Some(walker),
            }
        };
        let mut record = Vec::with_capacity(1100);
        records::prefix(&mut record);
        let result = Arc::new(Mutex::new(Encoded::default()));
        let reader = TreeReader {
            source,
            record,
            position: 0,
            body: Body::None,
            recheck: Recheck::default(),
            done: false,
            encoded: Encoded::default(),
            result: Arc::clone(&result),
        };
        Ok((reader, result))
    }

    fn next_item(&mut self) -> anyhow::Result<(Item, Option<Hold<Item>>)> {
        match &mut self.source {
            Source::Inline { walker, small } => {
                let event = walker
                    .next()
                    .expect("the walk goes on until its end record")?;
                let item = match event {
                    WalkEvent::Enter { name } => Item::Enter { name },
                    WalkEvent::File { parent, name } => {
                        let (content, extra) = prepare(&parent, &name, *small)?;
                        Item::File {
                            name,
                            content,
                            extra,
                        }
                    }
                    WalkEvent::Leave(check) => Item::Leave(check),
                    WalkEvent::End(check) => Item::End(check),
                };
                Ok((item, None))
            }
            Source::Ahead { window, .. } => {
                let (item, hold) = window
                    .take()?
                    .expect("the walk goes on until its end record");
                Ok((item, Some(hold)))
            }
        }
    }

    /// Puts the next record into `record` and its content, if any, into `body`.
    fn advance(&mut self) -> anyhow::Result<()> {
        self.record.clear();
        self.position = 0;
        if let Body::Large { file, .. } = std::mem::replace(&mut self.body, Body::None) {
            self.recheck.add(file)?;
        }
        let (item, hold) = self.next_item()?;
        match item {
            Item::Enter { name } => {
                debug_assert!(check(&name).is_ok());
                records::enter(&mut self.record, &name);
                self.encoded.stats.directories += 1;
            }
            Item::File {
                name,
                content,
                extra,
            } => {
                debug_assert!(check(&name).is_ok());
                records::file_header(&mut self.record, &name, content.len());
                self.encoded.stats.files += 1;
                self.encoded.stats.bytes = self
                    .encoded
                    .stats
                    .bytes
                    .checked_add(content.len())
                    .ok_or_else(|| anyhow::anyhow!("The folder is too large"))?;
                self.encoded.files_with_extra_streams += u64::from(extra);
                self.body = match content {
                    Prepared::Small(slab) => Body::Small {
                        slab,
                        position: 0,
                        _hold: hold,
                    },
                    Prepared::Large(file) => Body::Large { file, _hold: hold },
                };
            }
            Item::Leave(check) => {
                check.verify()?;
                records::leave(&mut self.record);
            }
            Item::End(check) => {
                check.verify()?;
                self.finish_walk()?;
                self.recheck.check(0)?;
                records::end(&mut self.record);
                self.done = true;
                *self.result.lock().unwrap() = self.encoded;
            }
        }
        Ok(())
    }

    /// The end record is written only after every thread has ended without an error.
    fn finish_walk(&mut self) -> anyhow::Result<()> {
        if let Source::Ahead { window, walker } = &mut self.source {
            anyhow::ensure!(window.take()?.is_none(), "The walk went on after its end");
            if walker.take().unwrap().join().is_err() {
                anyhow::bail!("The folder walker stopped unexpectedly");
            }
        }
        Ok(())
    }

    fn read_some(&mut self, buffer: &mut [u8]) -> anyhow::Result<usize> {
        loop {
            if self.position < self.record.len() {
                return Ok(copy(&self.record, &mut self.position, buffer));
            }
            let read = match &mut self.body {
                Body::None => 0,
                Body::Small { slab, position, .. } => copy(slab, position, buffer),
                Body::Large { file, .. } => file.read(buffer)?,
            };
            if read > 0 || self.done {
                return Ok(read);
            }
            self.advance()?;
        }
    }
}

fn copy(from: &[u8], position: &mut usize, to: &mut [u8]) -> usize {
    let len = to.len().min(from.len() - *position);
    to[..len].copy_from_slice(&from[*position..][..len]);
    *position += len;
    len
}

impl Read for TreeReader {
    /// Joins small records, so chunks are full. After an error every call must not be trusted, and the
    /// pipeline makes none.
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut filled = 0;
        while filled < buffer.len() {
            match self.read_some(&mut buffer[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) => return Err(io::Error::other(error)),
            }
        }
        Ok(filled)
    }
}

impl Drop for TreeReader {
    fn drop(&mut self) {
        if let Source::Ahead { window, walker } = &mut self.source
            && let Some(walker) = walker.take()
        {
            window.stop();
            walker.join().ok();
        }
    }
}

/// Runs on the walker thread. Its pool is joined before it returns.
fn walk_ahead(walker: Walker, window: &Window<Item>, policy: Policy) {
    // Without this, the reader would wait forever if this thread panics.
    struct OnPanic<'a>(&'a Window<Item>);
    impl Drop for OnPanic<'_> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0
                    .fail(anyhow::anyhow!("The folder walker stopped unexpectedly"));
            }
        }
    }
    let _on_panic = OnPanic(window);

    let small = policy.small_file;
    let mut pool = Pool::new(policy.workers, move |job: Job| {
        let Job {
            ticket,
            parent,
            name,
        } = job;
        let prepared = prepare(&parent, &name, small);
        // The parent handle must not outlive the credits of the ticket.
        drop(parent);
        match prepared {
            Ok((content, extra)) => {
                let (bytes, handles) = match &content {
                    Prepared::Small(slab) => (slab.len(), 0),
                    Prepared::Large(_) => (0, 1),
                };
                let item = Item::File {
                    name,
                    content,
                    extra,
                };
                ticket.complete(item, bytes, handles);
            }
            Err(error) => ticket.fail(error),
        }
    });
    for event in walker {
        let event = match event {
            Ok(event) => event,
            Err(error) => return window.fail(error),
        };
        let item = match event {
            WalkEvent::File { parent, name } => {
                let Ok(ticket) = window.reserve(small, 1) else {
                    return;
                };
                let job = Job {
                    ticket,
                    parent,
                    name,
                };
                if let Err(error) = pool.submit(job) {
                    return window.fail(error.into());
                }
                continue;
            }
            WalkEvent::Enter { name } => Item::Enter { name },
            WalkEvent::Leave(check) => Item::Leave(check),
            WalkEvent::End(check) => Item::End(check),
        };
        let handles = usize::from(matches!(item, Item::Leave(_) | Item::End(_)));
        let Ok(ticket) = window.reserve(0, handles) else {
            return;
        };
        ticket.complete(item, 0, handles);
    }
    pool.finish();
    window.close();
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::path::Path;
    use std::sync::mpsc::{RecvTimeoutError, channel};
    use std::time::{Duration, SystemTime};

    use cap_std::ambient_authority;
    use cap_std::fs::Dir;

    use super::super::LIMITS;
    use super::super::policy::Credits;
    use super::*;

    const WORKERS: [usize; 4] = [0, 1, 2, 4];

    /// The directory of every valid file in `tests/directory_vectors`. Entries without content are
    /// directories.
    const VECTORS: [(&str, &[(&str, Option<&str>)]); 9] = [
        ("empty-root", &[]),
        ("one-empty-file", &[("a", Some(""))]),
        (
            "project-files",
            &[
                (".note", Some("abc")),
                ("Empty", None),
                ("People", None),
                ("People/A", Some("")),
            ],
        ),
        (
            "empty-folders",
            &[("a", None), ("b", None), ("b/c", None), ("b/d", None)],
        ),
        (
            "nested-folders",
            &[
                ("a", None),
                ("a/b", None),
                ("a/b/c", None),
                ("a/b/c/deep.txt", Some("hi\n")),
                ("a/b/z", Some("1")),
                ("a/z", Some("2")),
                ("z", Some("3")),
            ],
        ),
        (
            "order-across-kinds",
            &[
                ("B", None),
                ("a", None),
                ("a b", Some("")),
                ("a-b", None),
                ("a.txt", Some("")),
                ("ab", None),
                ("b", Some("")),
            ],
        ),
        (
            "unicode-names",
            &[
                ("cafe\u{301}", Some("")),
                ("caf\u{e9}", Some("")),
                ("日本語", None),
                ("日本語/\u{ff5e}.txt", Some("")),
                ("日本語/😀", Some("")),
            ],
        ),
        (
            "file-bodies",
            &[
                ("a", Some("\0\x03\0")),
                ("b", Some("RYPD\x01\0")),
                ("c", Some("\n")),
            ],
        ),
        (
            "unusual-names",
            &[
                (" a", Some("")),
                ("...a", Some("")),
                (".con", Some("")),
                ("COM10", Some("")),
                ("CON-1", Some("")),
                ("NULL", Some("")),
                ("a.nul", Some("")),
                ("com", Some("")),
            ],
        ),
    ];

    /// A hang becomes a failure instead of a test run that never ends.
    fn within<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (sender, receiver) = channel();
        std::thread::spawn(move || sender.send(work()).ok());
        match receiver.recv_timeout(Duration::from_secs(60)) {
            Ok(result) => result,
            Err(RecvTimeoutError::Disconnected) => panic!("the thread of the test panicked"),
            Err(RecvTimeoutError::Timeout) => panic!("the test hangs"),
        }
    }

    fn walker(path: &Path) -> Walker {
        let root = Dir::open_ambient_dir(path, ambient_authority()).unwrap();
        Walker::new(root, Path::new("root"), LIMITS, None).unwrap()
    }

    fn reader(path: &Path, policy: Policy) -> TreeReader {
        TreeReader::new(walker(path), policy).unwrap().0
    }

    /// Reads to the end with a buffer of this size, which must be full except at the end.
    fn read_all(reader: &mut TreeReader, buffer: usize) -> io::Result<Vec<u8>> {
        let mut buffer = vec![0; buffer];
        let mut bytes = vec![];
        loop {
            let read = reader.read(&mut buffer)?;
            bytes.extend_from_slice(&buffer[..read]);
            if read < buffer.len() {
                assert_eq!(reader.read(&mut buffer)?, 0, "a short read before the end");
                return Ok(bytes);
            }
        }
    }

    fn vector(name: &str) -> Vec<u8> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/directory_vectors")
            .join(format!("{name}.hex"));
        let digits: String = fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with('#'))
            .flat_map(str::split_whitespace)
            .collect();
        crate::util::try_parse_hex_string(&digits).unwrap()
    }

    /// The records of a directory, made without the walker and `records`.
    fn expected_records(path: &Path) -> (Vec<u8>, TreeStats) {
        fn add(path: &Path, out: &mut Vec<u8>, stats: &mut TreeStats) {
            let mut names: Vec<String> = fs::read_dir(path)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            for name in names {
                let path = path.join(&name);
                let is_dir = path.is_dir();
                out.push(if is_dir { 1 } else { 2 });
                out.extend((name.len() as u16).to_le_bytes());
                out.extend(name.as_bytes());
                if is_dir {
                    stats.directories += 1;
                    add(&path, out, stats);
                    out.push(3);
                } else {
                    let content = fs::read(path).unwrap();
                    stats.files += 1;
                    stats.bytes += content.len() as u64;
                    out.extend((content.len() as u64).to_le_bytes());
                    out.extend(content);
                }
            }
        }
        let mut out = b"RYPD\x01".to_vec();
        let mut stats = TreeStats::default();
        add(path, &mut out, &mut stats);
        out.push(0);
        (out, stats)
    }

    #[test]
    fn real_directories_give_the_bytes_of_the_vectors() {
        for (name, entries) in VECTORS {
            let temp = tempfile::tempdir().unwrap();
            // Some filesystems do not tell names in other case or normalization apart.
            let mut clash = false;
            for (path, content) in entries {
                let path = temp.path().join(path);
                clash |= path.exists();
                match content {
                    Some(content) if !clash => fs::write(path, content).unwrap(),
                    None if !clash => fs::create_dir(path).unwrap(),
                    _ => break,
                }
            }
            if clash {
                eprintln!("skipped {name}: this filesystem takes two of its names for the same");
                continue;
            }
            for workers in WORKERS {
                for buffer in [1, 7, 1024 * 1024] {
                    let mut reader = reader(temp.path(), Policy::with_workers(workers));
                    let bytes = within(move || read_all(&mut reader, buffer)).unwrap();
                    assert_eq!(bytes, vector(name), "{name}, {workers}, {buffer}");
                }
            }
        }
    }

    #[test]
    fn workers_and_credits_change_no_byte() {
        const SMALL: usize = 1000;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path();
        let content = |len: usize| -> Vec<u8> { (0..len).map(|i| (i % 251) as u8).collect() };
        fs::write(path.join("0 first"), content(300_000)).unwrap();
        for dir in ["a", "a/deeper", "a/deeper/empty", "a-", "b", "b/empty", "z"] {
            fs::create_dir(path.join(dir)).unwrap();
        }
        // More files than the window has places, with sizes on both sides of the limit.
        for (i, dir) in ["", "a", "a/deeper", "b"].into_iter().enumerate() {
            for j in 0..40 {
                let len = [0, 1, SMALL - 1, SMALL, SMALL + 1, 5000, j][j % 7];
                fs::write(path.join(dir).join(format!("{j}.{i}")), content(len)).unwrap();
            }
        }
        let (expected, stats) = expected_records(path);

        let normal = Policy::with_workers(0).credits;
        let least = Credits {
            tasks: 1,
            bytes: SMALL,
            handles: 1,
        };
        let two = Credits {
            tasks: 2,
            bytes: 2 * SMALL,
            handles: 2,
        };
        for workers in WORKERS {
            for credits in [normal, two, least] {
                for buffer in [7, 64 * 1024] {
                    let policy = Policy {
                        workers,
                        small_file: SMALL,
                        credits,
                    };
                    let (mut reader, encoded) = TreeReader::new(walker(path), policy).unwrap();
                    let bytes = within(move || read_all(&mut reader, buffer)).unwrap();
                    assert!(bytes == expected, "{policy:?}, {buffer}");
                    assert_eq!(encoded.lock().unwrap().stats, stats, "{policy:?}");
                }
            }
        }
    }

    /// The error if `change` runs in the middle of the file `a`, which is large and has more small
    /// files after it.
    fn error_after(workers: usize, change: fn(&Path)) -> String {
        let temp = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c"] {
            let path = temp.path().join(name);
            fs::write(&path, [7; 100]).unwrap();
            // A change now gives another time, however coarse the clock of the filesystem is.
            let past = SystemTime::now() - Duration::from_secs(1000);
            let file = OpenOptions::new().write(true).open(path).unwrap();
            file.set_modified(past).unwrap();
        }
        let policy = Policy {
            small_file: 99,
            ..Policy::with_workers(workers)
        };
        let mut reader = reader(temp.path(), policy);
        within(move || {
            let mut start = [0; 40];
            reader.read_exact(&mut start).unwrap();
            assert_eq!(start[17..], [7; 23]);
            change(temp.path());
            read_all(&mut reader, 1000).unwrap_err().to_string()
        })
    }

    #[test]
    fn a_file_that_changes_while_it_is_read_is_an_error() {
        fn open(path: &Path) -> fs::File {
            OpenOptions::new().write(true).open(path.join("a")).unwrap()
        }
        let changes: [(&str, fn(&Path)); 4] = [
            ("became shorter", |path| open(path).set_len(50).unwrap()),
            // Shorter than what was read already.
            ("became shorter", |path| open(path).set_len(5).unwrap()),
            ("changed while it was read", |path| {
                open(path).set_len(101).unwrap()
            }),
            ("changed while it was read", |path| {
                open(path).write_all(b"new").unwrap()
            }),
        ];
        for workers in WORKERS {
            for (expected, change) in changes {
                let error = error_after(workers, change);
                assert!(error.contains("root/a'"), "{workers}: {error}");
                assert!(error.contains(expected), "{workers}: {error}");
            }
        }
    }

    #[test]
    fn a_directory_that_changes_while_it_is_read_is_an_error() {
        let changes: [fn(&Path); 3] = [
            |path| fs::write(path.join("d"), "new").unwrap(),
            |path| fs::remove_file(path.join("c")).unwrap(),
            |path| fs::rename(path.join("c"), path.join("d")).unwrap(),
        ];
        for workers in WORKERS {
            for change in changes {
                // Whether a worker misses the file or the check of the directory fails depends on time.
                let error = error_after(workers, change);
                assert!(error.contains("root"), "{workers}: {error}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_file_is_an_error() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        for name in ["a", "locked", "z"] {
            fs::write(temp.path().join(name), [7; 100]).unwrap();
        }
        let locked = temp.path().join("locked");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::File::open(&locked).is_ok() {
            eprintln!("skipped: this user can read every file");
            return;
        }
        for workers in WORKERS {
            for small_file in [10, 1000] {
                let policy = Policy {
                    small_file,
                    ..Policy::with_workers(workers)
                };
                let mut reader = reader(temp.path(), policy);
                let error = within(move || read_all(&mut reader, 1000)).unwrap_err();
                let error = error.to_string();
                assert!(error.contains("Error opening 'root/locked'"), "{error}");
            }
        }
    }

    /// How many handles of this process lead to a file in the directory.
    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)] // The integer types differ between systems.
    fn open_files(path: &Path) -> usize {
        use std::os::unix::fs::MetadataExt;

        let files: std::collections::HashSet<(u64, u64)> = fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().metadata().unwrap())
            .map(|metadata| (metadata.dev(), metadata.ino()))
            .collect();
        // The system gives out the lowest free number, and the tests together have far fewer handles.
        (0..4096)
            .filter(|&handle| {
                let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
                // SAFETY: a number that is not open is only an error, and `stat` has room for the result.
                // The structure is read only if the call has filled it.
                unsafe {
                    libc::fstat(handle, stat.as_mut_ptr()) == 0 && {
                        let stat = stat.assume_init();
                        files.contains(&(stat.st_dev as u64, stat.st_ino as u64))
                    }
                }
            })
            .count()
    }

    #[test]
    fn dropping_the_reader_early_closes_all_files() {
        let temp = tempfile::tempdir().unwrap();
        for i in 0..100 {
            fs::write(temp.path().join(format!("{i:03}")), [7; 100]).unwrap();
        }
        // Every file is a large one, so each place in the window holds an open file.
        let policy = |workers| Policy {
            small_file: 0,
            ..Policy::with_workers(workers)
        };
        for workers in WORKERS {
            // Before the first byte, inside a record, inside a file, between two files, and later.
            for read in [0, 7, 50, 5 + 114, 3000] {
                let mut walker = walker(temp.path());
                let Some(Ok(WalkEvent::File { parent, .. })) = walker.next() else {
                    panic!("the first entry is not a file");
                };
                // The walker, all tasks and all results have a reference to it.
                let root = Arc::downgrade(&parent);
                drop(parent);
                let (mut reader, _) = TreeReader::new(walker, policy(workers)).unwrap();
                let path = temp.path().to_path_buf();
                within(move || {
                    reader.read_exact(&mut vec![0; read]).unwrap();
                    #[cfg(unix)]
                    // The walker goes on when half of the window is free, so it holds at least the rest.
                    while workers > 0 && open_files(&path) < policy(workers).credits.handles / 2 {
                        std::thread::yield_now();
                    }
                    drop(reader);
                    assert_eq!(root.strong_count(), 0, "{workers}, {read}");
                    #[cfg(unix)]
                    assert_eq!(open_files(&path), 0, "{workers}, {read}");
                    drop(path);
                });
            }
        }
    }

    /// The walker closes the deepest directory last, so a reader that does not wait for it is found.
    #[test]
    fn dropping_the_reader_waits_for_a_walker_deep_in_the_tree() {
        crate::platform::raise_handle_limit();
        let temp = tempfile::tempdir().unwrap();
        let deepest = temp.path().join(["d"; 150].join("/"));
        fs::create_dir_all(&deepest).unwrap();
        for i in 0..10 {
            fs::write(deepest.join(format!("{i}")), "content").unwrap();
        }
        for workers in WORKERS {
            for _ in 0..5 {
                let mut walker = walker(temp.path());
                let parent = walker
                    .find_map(|event| match event.unwrap() {
                        WalkEvent::File { parent, .. } => Some(parent),
                        _ => None,
                    })
                    .unwrap();
                let deepest = Arc::downgrade(&parent);
                drop(parent);
                let policy = Policy {
                    credits: Credits {
                        tasks: 1,
                        ..Policy::with_workers(workers).credits
                    },
                    ..Policy::with_workers(workers)
                };
                let (mut reader, _) = TreeReader::new(walker, policy).unwrap();
                within(move || {
                    reader.read_exact(&mut [0; 20]).unwrap();
                    drop(reader);
                    assert_eq!(deepest.strong_count(), 0, "{workers}");
                });
            }
        }
    }

    #[test]
    fn everything_is_closed_before_the_end_is_reported() {
        let temp = tempfile::tempdir().unwrap();
        for i in 0..50 {
            fs::write(temp.path().join(format!("{i:03}")), [7; 100]).unwrap();
        }
        for workers in WORKERS {
            for small_file in [0, 1000] {
                let mut walker = walker(temp.path());
                let Some(Ok(WalkEvent::File { parent, .. })) = walker.next() else {
                    panic!("the first entry is not a file");
                };
                let root = Arc::downgrade(&parent);
                drop(parent);
                let policy = Policy {
                    small_file,
                    ..Policy::with_workers(workers)
                };
                let (mut reader, encoded) = TreeReader::new(walker, policy).unwrap();
                let reader = within(move || {
                    read_all(&mut reader, 1000).unwrap();
                    reader
                });
                assert_eq!(encoded.lock().unwrap().stats.files, 49);
                assert_eq!(root.strong_count(), 0, "{workers}, {small_file}");
                #[cfg(unix)]
                assert_eq!(open_files(temp.path()), 0, "{workers}, {small_file}");
                drop(reader);
            }
        }
    }
}
