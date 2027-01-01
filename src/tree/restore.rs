//! `RestoreSink`: writes a decoded tree into a private directory.
//!
//! The parser thread creates directories and writes large files. Workers create and write small files,
//! each of them completely received and checked before. A file gets its place from an open parent
//! directory and one name, never from a path.

use std::io::Write;
use std::sync::Arc;

use anyhow::{Context, ensure};
use cap_std::fs::{Dir, File};

use super::TreeSink;
use super::name::printable;
use super::policy::Policy;
use super::pool::Pool;
use super::prepare::Slab;
use super::window::{Gate, Pass};
use crate::cancel;
use crate::platform;

struct Folder {
    dir: Dir,
    /// Relative to the root, for messages.
    path: String,
}

struct Place {
    parent: Arc<Folder>,
    name: String,
}

impl Place {
    fn create(&self) -> anyhow::Result<File> {
        platform::create_private_file(&self.parent.dir, self.name.as_ref())
            .map_err(|error| self.explain(error))
    }

    fn explain(&self, error: std::io::Error) -> anyhow::Error {
        let path = self.path();
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow::anyhow!(
                "'{path}' has the same name as another entry on this filesystem. Restore to a filesystem that tells them apart."
            )
        } else {
            anyhow::Error::new(error).context(format!("Error creating '{path}'"))
        }
    }

    fn path(&self) -> String {
        join(&self.parent.path, &self.name)
    }

    fn write(&self, file: &mut File, data: &[u8]) -> anyhow::Result<()> {
        file.write_all(data)
            .with_context(|| format!("Error writing '{}'", self.path()))
    }

    fn close(&self, file: File) -> anyhow::Result<()> {
        platform::finish_tree_file(file).with_context(|| format!("Error writing '{}'", self.path()))
    }
}

fn join(parent: &str, name: &str) -> String {
    let name = printable(name.as_ref());
    if parent.is_empty() {
        name
    } else {
        format!("{parent}/{name}")
    }
}

struct Job {
    pass: Pass,
    place: Place,
    content: Slab,
}

enum Current {
    None,
    Collecting(Job),
    Writing { place: Place, file: File },
}

pub struct RestoreSink {
    current: Current,
    pool: Option<Pool<Job>>,
    gate: Gate,
    folders: Vec<Arc<Folder>>,
    small_file: usize,
}

impl RestoreSink {
    /// `root` is empty and private. Nothing outside of it is ever touched.
    pub fn new(root: Dir, policy: Policy) -> RestoreSink {
        let pool = (policy.workers > 0).then(|| {
            Pool::new(policy.workers, |job: Job| {
                let Job {
                    pass,
                    place,
                    content,
                } = job;
                let result = (|| {
                    let mut file = place.create()?;
                    place.write(&mut file, &content)?;
                    place.close(file)
                })();
                drop((place, content));
                pass.finish(result);
            })
        });
        RestoreSink {
            current: Current::None,
            pool,
            gate: Gate::new(policy.credits),
            folders: vec![Arc::new(Folder {
                dir: root,
                path: String::new(),
            })],
            small_file: policy.small_file,
        }
    }

    fn place(&self, name: &str) -> Place {
        Place {
            parent: Arc::clone(self.folders.last().unwrap()),
            name: name.into(),
        }
    }
}

impl TreeSink for RestoreSink {
    fn enter(&mut self, name: &str) -> anyhow::Result<()> {
        cancel::check()?;
        let place = self.place(name);
        let dir = platform::create_private_dir(&place.parent.dir, name.as_ref())
            .map_err(|error| place.explain(error))?;
        self.folders.push(Arc::new(Folder {
            dir,
            path: place.path(),
        }));
        Ok(())
    }

    fn file(&mut self, name: &str, size: u64) -> anyhow::Result<()> {
        cancel::check()?;
        let place = self.place(name);
        self.current = if self.pool.is_some() && size <= self.small_file as u64 {
            let size = size as usize;
            let pass = self.gate.reserve(size, 1)?;
            Current::Collecting(Job {
                pass,
                place,
                content: Slab::with_capacity(size),
            })
        } else {
            let file = place.create()?;
            Current::Writing { place, file }
        };
        Ok(())
    }

    fn data(&mut self, data: &[u8]) -> anyhow::Result<()> {
        match &mut self.current {
            Current::Collecting(job) => {
                job.content.extend(data);
                Ok(())
            }
            Current::Writing { place, file } => place.write(file, data),
            Current::None => unreachable!("the decoder starts a file before its data"),
        }
    }

    fn end_file(&mut self) -> anyhow::Result<()> {
        match std::mem::replace(&mut self.current, Current::None) {
            Current::Collecting(job) => self
                .pool
                .as_mut()
                .unwrap()
                .submit(job)
                .context("Error starting a thread"),
            Current::Writing { place, file } => place.close(file),
            Current::None => unreachable!("the decoder ends only files that it started"),
        }
    }

    fn leave(&mut self) -> anyhow::Result<()> {
        // Files in work keep their own reference to the open directory.
        self.folders.pop();
        Ok(())
    }

    fn finish(&mut self) -> anyhow::Result<()> {
        ensure!(
            self.folders.len() == 1,
            "The folder records are not complete"
        );
        if let Some(pool) = self.pool.take() {
            pool.finish();
        }
        self.gate.wait_idle()?;
        self.folders.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use std::sync::Weak;
    use std::sync::mpsc::channel;
    use std::thread;
    use std::time::Duration;

    use cap_std::ambient_authority;

    use super::super::decode::TreeDecoder;
    use super::super::policy::Credits;
    use super::super::{LIMITS, records};
    use super::*;

    const WORKERS: [usize; 4] = [0, 1, 2, 4];
    const SMALL: usize = 100;

    fn policy(workers: usize, tasks: usize) -> Policy {
        Policy {
            workers,
            small_file: SMALL,
            credits: Credits {
                tasks,
                bytes: 3 * SMALL,
                handles: tasks,
            },
        }
    }

    /// The second value has no references once every handle in the tree is closed.
    fn sink(root: &Path, policy: Policy) -> (RestoreSink, Weak<Folder>) {
        let dir = Dir::open_ambient_dir(root, ambient_authority()).unwrap();
        let sink = RestoreSink::new(dir, policy);
        let handles = Arc::downgrade(&sink.folders[0]);
        (sink, handles)
    }

    fn add(sink: &mut RestoreSink, name: &str, content: &[u8]) -> anyhow::Result<()> {
        sink.file(name, content.len() as u64)?;
        for part in content.chunks(33) {
            sink.data(part)?;
        }
        sink.end_file()
    }

    /// A hang becomes a failure instead of a test run that never ends. The limit is long, because each
    /// file is synced on macOS, and that took 27 seconds here while other programs flushed the drive.
    fn within<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (sender, receiver) = channel();
        let worker = thread::spawn(move || sender.send(work()).ok());
        match receiver.recv_timeout(Duration::from_secs(300)) {
            Ok(result) => result,
            Err(_) if worker.is_finished() => panic!("the work failed"),
            Err(_) => panic!("the test hangs"),
        }
    }

    fn content(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn every_number_of_workers_restores_the_same_files() {
        // On both sides of the size that decides who writes a file.
        let sizes = [0, 1, SMALL - 1, SMALL, SMALL + 1, 3 * SMALL + 1, 5000];
        for workers in WORKERS {
            for tasks in [1, 2, 32] {
                let temp = tempfile::tempdir().unwrap();
                let root = temp.path().to_owned();
                within(move || {
                    let (mut sink, handles) = sink(&root, policy(workers, tasks));
                    for folder in ["a", "b", "c"] {
                        sink.enter(folder).unwrap();
                        for round in 0..5 {
                            for size in sizes {
                                add(&mut sink, &format!("{round}-{size}"), &content(size)).unwrap();
                            }
                        }
                        sink.enter("empty").unwrap();
                        sink.leave().unwrap();
                        sink.leave().unwrap();
                    }
                    add(&mut sink, "last", b"").unwrap();
                    sink.finish().unwrap();
                    // The sink still exists. Windows can only rename the tree without open handles.
                    assert_eq!(handles.strong_count(), 0);
                });

                for folder in ["a", "b", "c"] {
                    let folder = temp.path().join(folder);
                    let restored: BTreeMap<String, usize> = fs::read_dir(&folder)
                        .unwrap()
                        .map(|entry| entry.unwrap())
                        .filter(|entry| entry.file_type().unwrap().is_file())
                        .map(|entry| {
                            let data = fs::read(entry.path()).unwrap();
                            assert!(data == content(data.len()), "{:?}", entry.path());
                            (entry.file_name().into_string().unwrap(), data.len())
                        })
                        .collect();
                    let expected = (0..5)
                        .flat_map(|round| sizes.map(|size| (format!("{round}-{size}"), size)))
                        .collect();
                    assert_eq!(restored, expected, "{workers} workers, {tasks} tasks");
                    assert_eq!(fs::read_dir(folder.join("empty")).unwrap().count(), 0);
                }
                assert_eq!(fs::read(temp.path().join("last")).unwrap(), b"");
                assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 4);
            }
        }
    }

    /// The other name stands for one that the filesystem does not tell apart. The parser has accepted
    /// every record, with the end record, before anyone looks at the result of the worker.
    #[test]
    fn a_worker_that_fails_after_the_last_record_fails_the_end() {
        for workers in [1, 2, 4] {
            let temp = tempfile::tempdir().unwrap();
            fs::write(temp.path().join("a"), "other").unwrap();
            let mut stream = vec![];
            records::prefix(&mut stream);
            records::file_header(&mut stream, "a", 3);
            stream.extend(b"new");
            records::end(&mut stream);

            let (sink, handles) = sink(temp.path(), policy(workers, 32));
            let error = within(move || {
                let mut decoder = TreeDecoder::new(sink, LIMITS);
                decoder.push(&stream).unwrap();
                decoder.finish().unwrap_err()
            });
            let error = format!("{error:#}");
            assert!(
                error.contains("'a' has the same name as another"),
                "{error}"
            );
            assert_eq!(handles.strong_count(), 0);
            assert_eq!(fs::read(temp.path().join("a")).unwrap(), b"other");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_loses_its_rights_fails_the_end() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let folder = temp.path().join("d");
        for workers in [1, 2, 4] {
            let (mut sink, handles) = sink(temp.path(), policy(workers, 32));
            sink.enter("d").unwrap();
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
            if fs::write(folder.join("probe"), "").is_ok() {
                eprintln!("skipped: this user may write everywhere");
                return;
            }
            let error = within(move || {
                add(&mut sink, "a", b"new").unwrap();
                sink.leave().unwrap();
                sink.finish().unwrap_err()
            });
            let error = format!("{error:#}");
            assert!(error.contains("Error creating 'd/a'"), "{error}");
            assert_eq!(handles.strong_count(), 0);
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
            fs::remove_dir(&folder).unwrap();
        }
    }

    #[test]
    fn an_error_of_a_worker_stops_the_parser() {
        for workers in WORKERS {
            for tasks in [1, 2, 32] {
                let temp = tempfile::tempdir().unwrap();
                fs::write(temp.path().join("0000"), "other").unwrap();
                let (mut sink, handles) = sink(temp.path(), policy(workers, tasks));
                let (accepted, error) = within(move || {
                    // The credits hold far fewer files, so the parser must see the error before the end.
                    for index in 0..1000 {
                        if let Err(error) = add(&mut sink, &format!("{index:04}"), &[1; 50]) {
                            return (index, format!("{error:#}"));
                        }
                    }
                    panic!("the parser went on")
                });
                assert!(error.contains("'0000' has the same name"), "{error}");
                if tasks == 1 {
                    // The next file waits for the result of the only one before it.
                    assert_eq!(accepted, usize::from(workers > 0));
                }
                assert_eq!(handles.strong_count(), 0);
                assert_eq!(fs::read(temp.path().join("0000")).unwrap(), b"other");
            }
        }
    }

    #[test]
    fn dropping_an_unfinished_sink_ends_all_work() {
        for workers in WORKERS {
            // In the middle of a small and of a large file.
            for size in [SMALL, SMALL + 1] {
                let temp = tempfile::tempdir().unwrap();
                let root = temp.path().to_owned();
                let handles = within(move || {
                    let policy = Policy {
                        credits: Credits {
                            tasks: 64,
                            bytes: 64 * SMALL,
                            handles: 64,
                        },
                        ..policy(workers, 64)
                    };
                    let (mut sink, handles) = sink(&root, policy);
                    sink.enter("d").unwrap();
                    for index in 0..63 {
                        add(&mut sink, &format!("{index:02}"), &[1; SMALL]).unwrap();
                    }
                    sink.file("last", size as u64).unwrap();
                    sink.data(&[1; SMALL / 2]).unwrap();
                    drop(sink);
                    handles
                });
                assert_eq!(handles.strong_count(), 0);
                // A thread that is still there could create a file in the meantime.
                fs::remove_dir_all(temp.path().join("d")).unwrap();
            }
        }
    }
}
