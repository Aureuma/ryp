//! The few filesystem operations that the standard library and cap-std do not offer in a safe form.
//! Every name is one component, resolved in an open directory, and never followed if it is a link.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Component, Path};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cap_std::ambient_authority;
use cap_std::fs::{Dir, File};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as system;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as system;

/// Rights that a file gets after it has its final name.
pub use system::FinalRights;

/// Identity of a file or directory on this machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileId {
    pub volume: u64,
    pub index: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
    /// A symbolic link, a junction, or another reparse point that leads elsewhere.
    Link,
    Special,
}

/// What an open or named object looks like now. Two equal stamps mean that no change was observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub kind: Kind,
    pub id: FileId,
    /// The mount, where the system tells it. Otherwise the volume.
    pub mount: u64,
    pub len: u64,
    pub modified: (i64, u32),
    pub changed: (i64, u32),
}

/// Opens the parent of a path that a user gave. Links in the parent path are followed.
pub fn open_parent(path: &Path) -> io::Result<Dir> {
    let parent = match path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Path::new("."),
        Some(parent) => parent,
        None => return Err(io::ErrorKind::InvalidInput.into()),
    };
    match Dir::open_ambient_dir(parent, ambient_authority()) {
        // Files can still be used in a directory that does not let the user list them.
        #[cfg(unix)]
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            system::open_dir_to_search(parent)
        }
        result => result,
    }
}

pub fn stamp_file(file: &File) -> io::Result<Stamp> {
    system::stamp_file(file)
}

/// The stamp of a file that is about to be read, chosen so that every later change gives another one.
/// `None` if the file changes all the time.
pub fn settled_stamp(file: &mut File) -> io::Result<Option<Stamp>> {
    use std::io::{Read, Seek};

    if system::is_placeholder(file)? {
        // Downloads the content, so that this does not look like a change later.
        let _: usize = file.read(&mut [0])?;
        file.rewind()?;
    }
    for _ in 0..4 {
        let stamp = stamp_file(file)?;
        let wait = unsettled(&stamp, SystemTime::now());
        if wait.is_zero() {
            return Ok(Some(stamp));
        }
        std::thread::sleep(wait);
    }
    Ok(None)
}

/// How long a change could still leave the times as they are, because the filesystem or the system
/// counts them in steps.
fn unsettled(stamp: &Stamp, now: SystemTime) -> Duration {
    let whole = |time: (i64, u32)| time.1.is_multiple_of(10_000_000);
    let step = if whole(stamp.modified) && whole(stamp.changed) {
        // FAT counts in steps of two seconds, and others in seconds. The rest is for a write that started
        // before the step ended and is still running.
        Duration::from_millis(2200)
    } else if cfg!(target_os = "macos") {
        return Duration::ZERO;
    } else {
        // Linux and Windows take the time from a timer tick.
        Duration::from_millis(20)
    };
    let (seconds, nanos) = stamp.modified.max(stamp.changed);
    let latest = UNIX_EPOCH + Duration::new(seconds.max(0) as u64, nanos);
    match now.duration_since(latest) {
        Ok(age) => step.saturating_sub(age),
        // Windows rounds the times of FAT up, so changes give the same time until then.
        Err(ahead) if ahead.duration() <= step => ahead.duration() + step,
        // A time far in the future says nothing.
        Err(_) => Duration::ZERO,
    }
}

pub fn stamp_dir(dir: &Dir) -> io::Result<Stamp> {
    system::stamp_dir(dir)
}

/// Looks at a name without opening or following it.
pub fn stamp_child(parent: &Dir, name: &OsStr) -> io::Result<Stamp> {
    system::stamp_child(parent, component(name)?)
}

/// The names in a directory, in no order and without `.` and `..`.
pub fn names(dir: &Dir) -> io::Result<impl Iterator<Item = io::Result<OsString>>> {
    system::names(dir)
}

/// Opens a file to read. Never waits for a FIFO. The caller checks the stamp of the result.
pub fn open_child_file(parent: &Dir, name: &OsStr) -> io::Result<File> {
    system::open_child_file(parent, component(name)?)
}

/// Opens a file that is about to be replaced. This fails if the user may not write to it. The content
/// stays as it is, and the caller checks the stamp of the result.
pub fn open_replaced_file(parent: &Dir, name: &OsStr) -> io::Result<File> {
    system::open_replaced_file(parent, component(name)?)
}

pub fn open_child_dir(parent: &Dir, name: &OsStr) -> io::Result<Dir> {
    system::open_child_dir(parent, component(name)?)
}

/// Creates a file that only the current user can access, and opens it to read and write. Fails if the
/// name exists in any form.
pub fn create_private_file(parent: &Dir, name: &OsStr) -> io::Result<File> {
    system::create_private_file(parent, component(name)?)
}

/// Creates and opens a directory that only the current user can access. Fails if the name exists.
pub fn create_private_dir(parent: &Dir, name: &OsStr) -> io::Result<Dir> {
    system::create_private_dir(parent, component(name)?)
}

/// Takes back all rights that `set_default_rights` or `copy_rights` gave, so that the file can be deleted.
pub fn make_private(file: &File) -> io::Result<()> {
    system::make_private(file)
}

/// Gives a private file the rights that a new file in `parent` gets. `probe` is an unused name there.
/// The result is for the time after the last rename.
pub fn set_default_rights(file: &File, parent: &Dir, probe: &OsStr) -> io::Result<FinalRights> {
    system::set_default_rights(file, parent, component(probe)?)
}

/// Gives `to` the rights and the extended attributes of `from`. Never gives access to anyone who has
/// none to `from`. The result is for the time after the last rename.
pub fn copy_rights(from: &File, to: &File) -> io::Result<FinalRights> {
    system::copy_rights(from, to)
}

/// Renames in one step and fails with `AlreadyExists` if the target exists in any form. Fails with
/// `Unsupported` if the filesystem has no such operation. There is no fallback.
pub fn rename_noreplace(
    from: &Dir,
    from_name: &OsStr,
    to: &Dir,
    to_name: &OsStr,
) -> io::Result<()> {
    system::rename_noreplace(from, component(from_name)?, to, component(to_name)?)
}

/// Renames a file in one step and replaces a file that has the target name.
pub fn rename_replace(from: &Dir, from_name: &OsStr, to: &Dir, to_name: &OsStr) -> io::Result<()> {
    system::rename_replace(from, component(from_name)?, to, component(to_name)?)
}

/// Deletes a file or a link, not what the link points to.
pub fn remove_file(parent: &Dir, name: &OsStr) -> io::Result<()> {
    system::remove_file(parent, component(name)?)
}

/// Deletes an empty directory.
pub fn remove_dir(parent: &Dir, name: &OsStr) -> io::Result<()> {
    system::remove_dir(parent, component(name)?)
}

/// Makes a rename in this directory durable where the system can do that.
pub fn sync_dir(dir: &Dir) -> io::Result<()> {
    system::sync_dir(dir)
}

/// Makes the content of a file durable, without a full flush of the drive cache.
pub fn sync_file(file: &File) -> io::Result<()> {
    system::sync_file(file)
}

/// Makes a file durable that an original is deleted for, with a full flush of the drive cache.
pub fn sync_drive(file: &File) -> io::Result<()> {
    system::sync_drive(file)
}

/// Closes a file of a new tree and returns the errors that are only known then. Together with
/// `sync_tree` this makes the content durable, on Windows as far as the system does by itself.
pub fn finish_tree_file(file: File) -> io::Result<()> {
    system::finish_tree_file(file)
}

/// The last step for a new tree, after `finish_tree_file` for each of its files.
pub fn sync_tree(root: &Dir) -> io::Result<()> {
    system::sync_tree(root)
}

/// Whether the file has data that ryp does not keep: a resource fork or alternate streams. Fails if the
/// system cannot tell.
pub fn has_extra_streams(file: &File) -> io::Result<bool> {
    system::has_extra_streams(file)
}

/// Raises the limit of open files as far as the system lets us, and returns it.
pub fn raise_handle_limit() -> usize {
    system::raise_handle_limit()
}

/// Refuses a name that could lead out of its directory or, on Windows, to a stream of a file.
fn component(name: &OsStr) -> io::Result<&OsStr> {
    let mut parts = Path::new(name).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(part)), None)
            if part == name && !(cfg!(windows) && name.as_encoded_bytes().contains(&b':')) =>
        {
            Ok(name)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not the name of a file or folder",
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Write};

    use super::*;

    fn open(path: &Path) -> Dir {
        Dir::open_ambient_dir(path, ambient_authority()).unwrap()
    }

    fn name(name: &str) -> &OsStr {
        OsStr::new(name)
    }

    fn sorted_names(dir: &Dir) -> Vec<OsString> {
        let mut names: Vec<_> = names(dir).unwrap().map(Result::unwrap).collect();
        names.sort();
        names
    }

    #[test]
    fn only_single_components_are_names() {
        for bad in ["", ".", "..", "/", "a/b", "a/", "./a", "/a", "../a"] {
            assert_eq!(
                component(name(bad)).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{bad:?}"
            );
        }
        for good in ["a", ".a", "...", "a b", "\u{e9}"] {
            assert_eq!(component(name(good)).unwrap(), good);
        }
        #[cfg(windows)]
        for bad in ["a\\b", "C:", "a:b", "C:\\"] {
            assert!(component(name(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn parents_of_user_paths() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir(temp.path().join("sub")).unwrap();
        let id = stamp_dir(&open(temp.path())).unwrap().id;
        for path in ["new", "sub", "sub/"] {
            let parent = open_parent(&temp.path().join(path)).unwrap();
            assert_eq!(stamp_dir(&parent).unwrap().id, id);
        }
        let current = stamp_dir(&open(Path::new("."))).unwrap().id;
        assert_eq!(
            stamp_dir(&open_parent(Path::new("new")).unwrap())
                .unwrap()
                .id,
            current
        );
        assert!(open_parent(Path::new("/")).is_err());
        assert!(open_parent(&temp.path().join("missing/new")).is_err());
    }

    #[test]
    fn stamps_of_a_name_and_of_its_handle_are_equal() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("file"), "abc").unwrap();
        fs::create_dir(temp.path().join("dir")).unwrap();
        let dir = open(temp.path());

        let file = stamp_child(&dir, name("file")).unwrap();
        assert_eq!((file.kind, file.len), (Kind::File, 3));
        let mut opened = open_child_file(&dir, name("file")).unwrap();
        assert_eq!(stamp_file(&opened).unwrap(), file);
        let mut content = String::new();
        opened.read_to_string(&mut content).unwrap();
        assert_eq!(content, "abc");

        let child = stamp_child(&dir, name("dir")).unwrap();
        assert_eq!(child.kind, Kind::Directory);
        assert_ne!(child.id, file.id);
        assert_eq!(child.mount, file.mount);
        assert_eq!(
            stamp_dir(&open_child_dir(&dir, name("dir")).unwrap()).unwrap(),
            child
        );

        fs::write(temp.path().join("file"), "abcd").unwrap();
        assert_ne!(stamp_child(&dir, name("file")).unwrap(), file);
        assert_eq!(stamp_child(&dir, name("file")).unwrap().id, file.id);
        assert_eq!(
            stamp_child(&dir, name("missing")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn a_directory_can_be_listed_again() {
        let temp = tempfile::tempdir().unwrap();
        let dir = open(temp.path());
        assert!(sorted_names(&dir).is_empty());
        let mut expected: Vec<OsString> = (0..500).map(|i| format!("name {i}").into()).collect();
        expected.sort();
        for name in &expected {
            create_private_file(&dir, name).unwrap();
        }
        assert_eq!(sorted_names(&dir), expected);
        assert_eq!(sorted_names(&dir), expected);
    }

    #[test]
    fn creation_is_exclusive() {
        let temp = tempfile::tempdir().unwrap();
        let dir = open(temp.path());
        let mut file = create_private_file(&dir, name("file")).unwrap();
        file.write_all(b"abc").unwrap();
        sync_file(&file).unwrap();
        finish_tree_file(file).unwrap();
        create_private_dir(&dir, name("dir")).unwrap();
        for taken in ["file", "dir"] {
            for error in [
                create_private_file(&dir, name(taken)).err().unwrap(),
                create_private_dir(&dir, name(taken)).err().unwrap(),
            ] {
                assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
            }
        }
        assert_eq!(fs::read(temp.path().join("file")).unwrap(), b"abc");
        sync_dir(&dir).unwrap();
    }

    #[test]
    fn rename_never_replaces() {
        let temp = tempfile::tempdir().unwrap();
        let dir = open(temp.path());
        let sub = create_private_dir(&dir, name("sub")).unwrap();
        fs::write(temp.path().join("from"), "from").unwrap();
        fs::write(temp.path().join("file"), "file").unwrap();
        fs::create_dir(temp.path().join("empty")).unwrap();
        fs::create_dir(temp.path().join("from dir")).unwrap();
        for from in ["from", "from dir"] {
            for to in ["file", "empty"] {
                let error = rename_noreplace(&dir, name(from), &dir, name(to)).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{from} {to}");
            }
        }
        assert_eq!(fs::read(temp.path().join("file")).unwrap(), b"file");

        rename_noreplace(&dir, name("from"), &dir, name("to")).unwrap();
        rename_noreplace(&dir, name("to"), &sub, name("moved")).unwrap();
        rename_noreplace(&dir, name("from dir"), &dir, name("to dir")).unwrap();
        assert_eq!(fs::read(temp.path().join("sub/moved")).unwrap(), b"from");
        assert_eq!(sorted_names(&dir), ["empty", "file", "sub", "to dir"]);

        rename_replace(&sub, name("moved"), &dir, name("file")).unwrap();
        assert_eq!(fs::read(temp.path().join("file")).unwrap(), b"from");
        assert!(sorted_names(&sub).is_empty());
    }

    #[test]
    fn removal() {
        let temp = tempfile::tempdir().unwrap();
        let dir = open(temp.path());
        let sub = create_private_dir(&dir, name("sub")).unwrap();
        let file = create_private_file(&sub, name("file")).unwrap();
        assert!(remove_dir(&dir, name("sub")).is_err());
        // The name is gone at once, even while the file is open.
        remove_file(&sub, name("file")).unwrap();
        assert!(sorted_names(&sub).is_empty());
        drop((file, sub));
        remove_dir(&dir, name("sub")).unwrap();
        assert!(sorted_names(&dir).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_cannot_be_listed_works_as_parent() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let rights = |mode| fs::set_permissions(temp.path(), PermissionsExt::from_mode(mode));
        fs::write(temp.path().join("file"), "").unwrap();
        rights(0o300).unwrap();
        let result = open_parent(&temp.path().join("file")).and_then(|dir| {
            stamp_child(&dir, name("file"))?;
            create_private_file(&dir, name("new"))?;
            rename_noreplace(&dir, name("new"), &dir, name("newer"))?;
            sync_dir(&dir)?;
            remove_file(&dir, name("newer"))
        });
        rights(0o700).unwrap();
        result.unwrap();
    }

    #[test]
    fn default_rights_are_those_of_a_new_file() {
        let temp = tempfile::tempdir().unwrap();
        let dir = open(temp.path());
        let file = create_private_file(&dir, name("private")).unwrap();
        let rights = set_default_rights(&file, &dir, name("probe")).unwrap();
        rights.apply(&file).unwrap();
        assert_eq!(sorted_names(&dir), ["private"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &str| {
                let metadata = fs::metadata(temp.path().join(path)).unwrap();
                metadata.permissions().mode() & 0o7777
            };
            fs::write(temp.path().join("normal"), "").unwrap();
            assert_eq!(mode("private"), mode("normal"));
        }
    }

    #[test]
    fn waits_only_for_times_that_could_hide_a_change() {
        let now = UNIX_EPOCH + Duration::from_secs(100);
        let wait = |modified, changed| {
            let temp = tempfile::tempdir().unwrap();
            let stamp = Stamp {
                modified,
                changed,
                ..stamp_dir(&open(temp.path())).unwrap()
            };
            unsettled(&stamp, now)
        };
        assert_eq!(wait((99, 0), (0, 0)), Duration::from_millis(1200));
        assert_eq!(wait((99, 10_000_000), (98, 0)), Duration::from_millis(1210));
        assert_eq!(wait((97, 0), (97, 0)), Duration::ZERO);
        assert_eq!(wait((101, 0), (0, 0)), Duration::from_millis(3200));
        assert_eq!(wait((200, 0), (200, 0)), Duration::ZERO);
        let fine = wait((99, 995_000_100), (99, 995_000_100));
        let expected = Duration::from_nanos(if cfg!(target_os = "macos") {
            0
        } else {
            15_000_100
        });
        assert_eq!(fine, expected);
    }

    #[test]
    fn the_handle_limit_allows_a_deep_tree() {
        let limit = raise_handle_limit();
        assert!(limit > 256, "{limit}");
        assert_eq!(raise_handle_limit(), limit);
    }
}
