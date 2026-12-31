//! Output that appears under its final name only when it is complete.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Seek, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow, bail, ensure};
use cap_std::fs::{Dir, File};

use crate::platform::{self, FileId, FinalRights, Kind, Stamp};
use crate::tree::name::printable;
use crate::util::to_hex_string;

/// Where an output goes: a name in an open parent directory.
#[derive(Debug)]
pub struct Target {
    pub parent: Dir,
    pub name: OsString,
    /// The path for messages.
    pub path: PathBuf,
}

impl Target {
    pub fn open(path: &Path) -> anyhow::Result<Target> {
        let name = path
            .file_name()
            .with_context(|| format!("'{}' does not end with a name", shown(path)))?;
        // The native calls would create names that no other program can open.
        #[cfg(windows)]
        crate::tree::name::check(
            name.to_str()
                .with_context(|| format!("'{}' is not valid Unicode", shown(path)))?,
        )?;
        let parent = platform::open_parent(path)
            .with_context(|| format!("Error opening the folder of '{}'", shown(path)))?;
        Ok(Target {
            parent,
            name: name.to_owned(),
            path: path.to_owned(),
        })
    }

    /// Whether anything has this name, including a link that leads nowhere.
    pub fn exists(&self) -> anyhow::Result<bool> {
        match platform::stamp_child(&self.parent, &self.name) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error).with_context(|| format!("Error reading '{}'", self.shown())),
        }
    }

    fn shown(&self) -> String {
        shown(&self.path)
    }

    fn creation_error(&self, error: io::Error) -> anyhow::Error {
        if error.kind() == io::ErrorKind::AlreadyExists {
            anyhow!("'{}' already exists", self.shown())
        } else {
            anyhow!(error).context(format!("Error creating '{}'", self.shown()))
        }
    }

    /// The last step of every publication.
    fn sync(&self) -> anyhow::Result<()> {
        platform::sync_dir(&self.parent).with_context(|| {
            format!(
                "'{}' exists and is complete, but a power failure could still remove it",
                self.shown()
            )
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publish {
    /// Fail if the name is taken.
    NoReplace,
    /// `--force` for single files: replace a regular file.
    ReplaceFile,
}

/// A private file beside its target. Dropping it deletes the file.
pub struct StagedFile {
    target: Target,
    dir: Dir,
    name: OsString,
    file: File,
    /// The file is still ours to delete.
    owned: bool,
}

impl StagedFile {
    pub fn create(target: Target) -> anyhow::Result<StagedFile> {
        StagedFile::create_as(target, random_name()?)
    }

    fn create_as(target: Target, name: OsString) -> anyhow::Result<StagedFile> {
        let dir = target
            .parent
            .try_clone()
            .map_err(|error| target.creation_error(error))?;
        let file = platform::create_private_file(&dir, &name)
            .map_err(|error| target.creation_error(error))?;
        Ok(StagedFile {
            target,
            dir,
            name,
            file,
            owned: true,
        })
    }

    pub fn path(&self) -> &Path {
        &self.target.path
    }

    /// A handle for the writer thread.
    pub fn file(&self) -> anyhow::Result<File> {
        self.file
            .try_clone()
            .with_context(|| format!("Error opening '{}'", self.target.shown()))
    }

    /// Syncs, gives the file its normal access rights, and renames it. Returns what it looks like then.
    pub fn publish(self, how: Publish) -> anyhow::Result<Stamp> {
        self.sync()?;
        let (target, id) = match how {
            Publish::NoReplace => self.publish_new(),
            Publish::ReplaceFile => self.publish_over(),
        }?;
        // Windows can set the times when the file is closed, which has happened now.
        platform::stamp_child(&target.parent, &target.name)
            .and_then(|stamp| {
                if stamp.id == id {
                    Ok(stamp)
                } else {
                    Err(replaced())
                }
            })
            .with_context(|| format!("Error creating '{}'", target.shown()))
    }

    fn sync(&self) -> anyhow::Result<()> {
        platform::sync_file(&self.file)
            .with_context(|| format!("Error writing '{}'", self.target.shown()))
    }

    fn set_default_rights(&self) -> anyhow::Result<FinalRights> {
        platform::set_default_rights(&self.file, &self.dir, &random_name()?)
            .with_context(|| format!("Error setting the rights of '{}'", self.target.shown()))
    }

    /// Whether the name in the directory still leads to the open file.
    fn is_named(&self, dir: &Dir, name: &OsStr) -> io::Result<bool> {
        Ok(platform::stamp_child(dir, name)?.id == platform::stamp_file(&self.file)?.id)
    }

    /// A rename takes whatever has the name, so check what it is before and after.
    fn check_ours(&self, dir: &Dir, name: &OsStr) -> anyhow::Result<()> {
        self.is_named(dir, name)
            .and_then(|ours| if ours { Ok(()) } else { Err(replaced()) })
            .with_context(|| format!("Error creating '{}'", self.target.shown()))
    }

    fn published(mut self, rights: &FinalRights) -> anyhow::Result<(Target, FileId)> {
        self.owned = false;
        self.check_ours(&self.target.parent, &self.target.name)?;
        let id = rights
            .apply(&self.file)
            .and_then(|()| platform::stamp_file(&self.file))
            .with_context(|| format!("Error setting the rights of '{}'", self.target.shown()))?
            .id;
        self.target.sync()?;
        Ok((self.target.try_clone()?, id))
    }

    fn publish_new(self) -> anyhow::Result<(Target, FileId)> {
        let rights = self.set_default_rights()?;
        self.check_ours(&self.dir, &self.name)?;
        let target = &self.target;
        match platform::rename_noreplace(&self.dir, &self.name, &target.parent, &target.name) {
            Ok(()) => self.published(&rights),
            Err(error) if error.kind() == io::ErrorKind::Unsupported => self.publish_link(&rights),
            Err(error) => Err(target.creation_error(error)),
        }
    }

    /// For filesystems that cannot rename without the risk of replacing a file, such as NFS. A second
    /// name is also created exclusively.
    fn publish_link(self, rights: &FinalRights) -> anyhow::Result<(Target, FileId)> {
        let target = &self.target;
        match self.dir.hard_link(&self.name, &target.parent, &target.name) {
            Ok(()) => {
                platform::remove_file(&self.dir, &self.name)
                    .with_context(|| format!("Error creating '{}'", target.shown()))?;
                self.published(rights)
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                Err(target.creation_error(error))
            }
            Err(_) => self.publish_copy(),
        }
    }

    /// For filesystems without links too, such as exFAT. It needs the space twice. The final name can be seen before the content is complete, but it is still created exclusively.
    fn publish_copy(self) -> anyhow::Result<(Target, FileId)> {
        let target = self.target.try_clone()?;
        let name = target.name.clone();
        let copy = StagedFile::create_as(target, name)?;
        self.copy_to(&copy)?;
        let rights = copy.set_default_rights()?;
        copy.published(&rights)
    }

    fn publish_over(mut self) -> anyhow::Result<(Target, FileId)> {
        match platform::stamp_child(&self.target.parent, &self.target.name) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return self.publish_new(),
            Ok(stamp) if stamp.kind == Kind::Link => {
                let path = fs::canonicalize(&self.target.path).with_context(|| {
                    format!("Error following the link '{}'", self.target.shown())
                })?;
                let target = Target::open(&path)?;
                if self.can_rename_to(&target)? {
                    self.target = target;
                } else {
                    let copy = StagedFile::create(target)?;
                    self.copy_to(&copy)?;
                    self = copy;
                }
            }
            // What this name is gets checked with the open file.
            _ => {}
        }
        self.replace()
    }

    fn can_rename_to(&self, target: &Target) -> anyhow::Result<bool> {
        let place = |dir| platform::stamp_dir(dir).map(|stamp| (stamp.mount, stamp.id.volume));
        Ok(place(&self.dir)? == place(&target.parent)?)
    }

    fn replace(self) -> anyhow::Result<(Target, FileId)> {
        let target = &self.target;
        let context = || format!("Error replacing '{}'", target.shown());
        let old =
            platform::open_replaced_file(&target.parent, &target.name).with_context(context)?;
        let kind = platform::stamp_file(&old).with_context(context)?.kind;
        ensure!(
            kind == Kind::File,
            "'{}' is not a regular file and cannot be replaced",
            target.shown()
        );
        let rights = platform::copy_rights(&old, &self.file).with_context(context)?;
        drop(old);
        self.check_ours(&self.dir, &self.name)?;
        platform::rename_replace(&self.dir, &self.name, &target.parent, &target.name)
            .with_context(context)?;
        self.published(&rights)
    }

    /// Copies the content and syncs the copy.
    fn copy_to(&self, copy: &StagedFile) -> anyhow::Result<()> {
        let (mut from, mut to) = (self.file()?.into_std(), copy.file()?.into_std());
        from.rewind()
            .and_then(|()| io::copy(&mut from, &mut to))
            .with_context(|| format!("Error writing '{}'", copy.target.shown()))?;
        copy.sync()
    }

    /// Deletes the file and reports what is left if that fails.
    pub fn discard(mut self) -> anyhow::Result<()> {
        self.owned = false;
        self.remove()
    }

    fn remove(&self) -> anyhow::Result<()> {
        let result = self.is_named(&self.dir, &self.name).and_then(|ours| {
            if ours {
                // The rights of a file to replace can forbid to delete it. If this fails, the deletion tells.
                let _ = platform::make_private(&self.file);
                platform::remove_file(&self.dir, &self.name)
            } else {
                Err(replaced())
            }
        });
        removal_result(result, &self.target.path, &self.name)
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if self.owned {
            report(self.remove());
        }
    }
}

/// A private directory beside its target. Dropping it deletes the directory and its content.
pub struct StagedTree {
    target: Target,
    name: OsString,
    id: FileId,
    /// Closed before the directory is renamed or deleted, which Windows requires.
    root: Option<Dir>,
    owned: bool,
}

impl StagedTree {
    /// Fails at once if the filesystem cannot publish a directory later.
    pub fn create(target: Target) -> anyhow::Result<StagedTree> {
        let name = random_name()?;
        let root = platform::create_private_dir(&target.parent, &name)
            .map_err(|error| target.creation_error(error))?;
        let id = platform::stamp_dir(&root)
            .map_err(|error| target.creation_error(error))?
            .id;
        let mut tree = StagedTree {
            target,
            name,
            id,
            root: Some(root),
            owned: true,
        };
        if cfg!(unix) {
            let name = random_name()?;
            tree.rename(&name)?;
            tree.name = name;
        }
        Ok(tree)
    }

    pub fn root(&self) -> anyhow::Result<Dir> {
        self.root
            .as_ref()
            .expect("only `publish` and `remove` close it")
            .try_clone()
            .with_context(|| format!("Error opening '{}'", self.target.shown()))
    }

    /// Renames the directory. Never replaces or merges.
    pub fn publish(mut self) -> anyhow::Result<()> {
        platform::sync_tree(&self.root()?)
            .with_context(|| format!("Error writing '{}'", self.target.shown()))?;
        self.root = None;
        self.check_ours(&self.name)?;
        self.rename(&self.target.name)?;
        self.owned = false;
        // Windows gives a directory on FAT another identity with its new name.
        if cfg!(unix) {
            self.check_ours(&self.target.name)?;
        }
        self.target.sync()
    }

    /// A rename takes whatever has the name, so check what it is before and after.
    fn check_ours(&self, name: &OsStr) -> anyhow::Result<()> {
        platform::stamp_child(&self.target.parent, name)
            .and_then(|named| {
                if named.id == self.id {
                    Ok(())
                } else {
                    Err(replaced())
                }
            })
            .with_context(|| format!("Error creating '{}'", self.target.shown()))
    }

    fn rename(&self, name: &OsStr) -> anyhow::Result<()> {
        let parent = &self.target.parent;
        match platform::rename_noreplace(parent, &self.name, parent, name) {
            Err(error) if error.kind() == io::ErrorKind::Unsupported => bail!(
                "The disk or network folder of '{}' does not let ryp create a folder safely. Choose a \
                 folder on a local disk with -o",
                self.target.shown()
            ),
            result => result.map_err(|error| self.target.creation_error(error)),
        }
    }

    /// Deletes the directory and reports what is left if that fails.
    pub fn discard(mut self) -> anyhow::Result<()> {
        self.owned = false;
        self.remove()
    }

    fn remove(&mut self) -> anyhow::Result<()> {
        self.root = None;
        let parent = &self.target.parent;
        let result = platform::open_child_dir(parent, &self.name).and_then(|root| {
            if platform::stamp_dir(&root)?.id != self.id {
                return Err(replaced());
            }
            let cleared = clear(&root);
            drop(root);
            platform::remove_dir(parent, &self.name).map_err(|error| cleared.err().unwrap_or(error))
        });
        removal_result(result, &self.target.path, &self.name)
    }
}

impl Drop for StagedTree {
    fn drop(&mut self) {
        if self.owned {
            report(self.remove());
        }
    }
}

impl Target {
    fn try_clone(&self) -> anyhow::Result<Target> {
        Ok(Target {
            parent: self
                .parent
                .try_clone()
                .map_err(|error| self.creation_error(error))?,
            name: self.name.clone(),
            path: self.path.clone(),
        })
    }
}

/// Deletes everything in a directory by handle, without following links and without paths, which could be
/// too long for the system. Continues after an error, so that as little as possible remains, and returns
/// the first one.
///
/// Nested directories are moved up before they are emptied. So two handles are enough for any depth, also
/// if the output failed because there were no more handles.
fn clear(root: &Dir) -> io::Result<()> {
    let mut first_error = Ok(());
    while remove_entries(root, None, &mut first_error) {}
    first_error
}

/// Deletes the files in a directory. Its directories are moved to `root`, or, if this is the root,
/// emptied and deleted. Returns whether anything changed, so that there can be more to do.
fn remove_entries(dir: &Dir, root: Option<&Dir>, first_error: &mut io::Result<()>) -> bool {
    /// Names are read in parts, because a list could be large and because some filesystems skip names
    /// if others are deleted while the list is read.
    const PART: usize = 4096;

    let names = platform::names(dir)
        .and_then(|names| names.take(PART).collect::<io::Result<Vec<_>>>())
        .unwrap_or_else(|error| {
            note(first_error, Err(error));
            vec![]
        });
    let mut progress = false;
    for name in names {
        let result = platform::stamp_child(dir, &name).and_then(|stamp| {
            if stamp.kind != Kind::Directory {
                platform::remove_file(dir, &name)
            } else if let Some(root) = root {
                let moved = random_name().map_err(io::Error::other)?;
                platform::rename_noreplace(dir, &name, root, &moved)
            } else {
                let child = platform::open_child_dir(dir, &name)?;
                while remove_entries(&child, Some(dir), first_error) {
                    progress = true;
                }
                drop(child);
                platform::remove_dir(dir, &name)
            }
        });
        progress |= result.is_ok();
        note(first_error, result);
    }
    progress
}

fn note(first_error: &mut io::Result<()>, result: io::Result<()>) {
    // Another program can delete entries at the same time.
    let missing = matches!(&result, Err(error) if error.kind() == io::ErrorKind::NotFound);
    if first_error.is_ok() && !missing {
        *first_error = result;
    }
}

/// 128 random bits, so that nobody can guess or occupy the name.
fn random_name() -> anyhow::Result<OsString> {
    let mut random = [0u8; 16];
    // SAFETY: the library is initialized first, and the pointer and length describe the array.
    unsafe {
        ensure!(
            libsodium_sys::sodium_init() != -1,
            "Error initializing libsodium"
        );
        libsodium_sys::randombytes_buf(random.as_mut_ptr().cast(), random.len());
    }
    Ok(format!(".ryp-{}", to_hex_string(random)).into())
}

fn replaced() -> io::Error {
    io::Error::other("another program replaced it")
}

fn removal_result(result: io::Result<()>, target: &Path, name: &OsStr) -> anyhow::Result<()> {
    match result {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error).with_context(|| {
            let path = target.with_file_name(name);
            format!("Unfinished output remains in '{}'", shown(&path))
        }),
        _ => Ok(()),
    }
}

/// For destructors, which cannot return an error.
fn report(result: anyhow::Result<()>) {
    if let Err(error) = result {
        let _ = writeln!(io::stderr(), "{}: {error:#}", crate::PKG_NAME);
    }
}

fn shown(path: &Path) -> String {
    printable(path.as_os_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(dir: &Path, name: &str) -> Target {
        Target::open(&dir.join(name)).unwrap()
    }

    fn staged(dir: &Path, name: &str, content: &str) -> StagedFile {
        let stage = StagedFile::create(target(dir, name)).unwrap();
        stage.file().unwrap().write_all(content.as_bytes()).unwrap();
        stage
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn stage_names_are_random() {
        let (a, b) = (random_name().unwrap(), random_name().unwrap());
        assert_ne!(a, b);
        assert_eq!(a.len(), ".ryp-".len() + 32);
        assert!(a.to_str().unwrap().starts_with(".ryp-"));
    }

    #[test]
    fn targets() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path();
        assert!(!target(path, "new").exists().unwrap());
        fs::write(path.join("file"), "").unwrap();
        assert!(target(path, "file").exists().unwrap());
        assert_eq!(target(path, "new/").name, "new");
        assert!(Target::open(&path.join("missing/new")).is_err());
        assert!(Target::open(&path.join("..")).is_err());
        assert!(Target::open(Path::new("/")).is_err());
    }

    #[test]
    fn a_file_appears_when_it_is_published() {
        let temp = tempfile::tempdir().unwrap();
        for how in [Publish::NoReplace, Publish::ReplaceFile] {
            let stage = staged(temp.path(), "new", "abc");
            assert!(!temp.path().join("new").exists());
            stage.publish(how).unwrap();
            assert_eq!(names(temp.path()), ["new"]);
            assert_eq!(fs::read(temp.path().join("new")).unwrap(), b"abc");
            fs::remove_file(temp.path().join("new")).unwrap();
        }
    }

    #[test]
    fn dropped_and_discarded_stages_disappear() {
        let temp = tempfile::tempdir().unwrap();
        let writer = {
            let stage = staged(temp.path(), "new", "abc");
            assert_eq!(names(temp.path()).len(), 1);
            stage.file().unwrap()
        };
        assert!(names(temp.path()).is_empty());
        drop(writer);
        staged(temp.path(), "new", "abc").discard().unwrap();
        drop(StagedTree::create(target(temp.path(), "new")).unwrap());
        assert!(names(temp.path()).is_empty());
    }

    #[test]
    fn a_collision_at_the_end_keeps_the_other_file() {
        let temp = tempfile::tempdir().unwrap();
        let stage = staged(temp.path(), "new", "abc");
        fs::write(temp.path().join("new"), "other").unwrap();
        let error = stage.publish(Publish::NoReplace).unwrap_err();
        assert!(error.to_string().contains("already exists"), "{error:#}");
        assert_eq!(names(temp.path()), ["new"]);
        assert_eq!(fs::read(temp.path().join("new")).unwrap(), b"other");
    }

    #[test]
    fn only_regular_files_are_replaced() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("file"), "old and longer").unwrap();
        staged(temp.path(), "file", "new")
            .publish(Publish::ReplaceFile)
            .unwrap();
        assert_eq!(fs::read(temp.path().join("file")).unwrap(), b"new");

        fs::create_dir(temp.path().join("dir")).unwrap();
        staged(temp.path(), "dir", "new")
            .publish(Publish::ReplaceFile)
            .unwrap_err();
        assert!(temp.path().join("dir").is_dir());
        assert_eq!(names(temp.path()), ["dir", "file"]);
    }

    #[test]
    fn a_copy_is_published_without_rename() {
        let temp = tempfile::tempdir().unwrap();
        staged(temp.path(), "new", "abc").publish_copy().unwrap();
        assert_eq!(names(temp.path()), ["new"]);
        assert_eq!(fs::read(temp.path().join("new")).unwrap(), b"abc");

        let error = staged(temp.path(), "new", "x").publish_copy().unwrap_err();
        assert!(error.to_string().contains("already exists"), "{error:#}");
        assert_eq!(names(temp.path()), ["new"]);
        assert_eq!(fs::read(temp.path().join("new")).unwrap(), b"abc");
    }

    #[test]
    fn a_link_is_published_without_rename() {
        let temp = tempfile::tempdir().unwrap();
        let publish = |content| {
            let stage = staged(temp.path(), "new", content);
            let rights = stage.set_default_rights().unwrap();
            stage.publish_link(&rights)
        };
        publish("abc").unwrap();
        let error = publish("x").unwrap_err();
        assert!(error.to_string().contains("already exists"), "{error:#}");
        assert_eq!(names(temp.path()), ["new"]);
        assert_eq!(fs::read(temp.path().join("new")).unwrap(), b"abc");
    }

    #[test]
    fn a_stage_that_another_program_replaced_is_not_deleted() {
        let temp = tempfile::tempdir().unwrap();
        let stage = staged(temp.path(), "new", "abc");
        let path = temp.path().join(&stage.name);
        fs::rename(&path, temp.path().join("moved")).unwrap();
        fs::write(&path, "other").unwrap();
        let error = format!("{:#}", stage.discard().unwrap_err());
        assert!(error.contains(".ryp-"), "{error}");
        assert_eq!(fs::read(&path).unwrap(), b"other");
    }

    #[test]
    fn a_tree_is_published_once() {
        let temp = tempfile::tempdir().unwrap();
        let stage = StagedTree::create(target(temp.path(), "tree")).unwrap();
        let root = stage.root().unwrap();
        platform::create_private_file(&root, OsStr::new("file"))
            .unwrap()
            .write_all(b"abc")
            .unwrap();
        drop(root);
        assert!(!temp.path().join("tree").exists());
        stage.publish().unwrap();
        assert_eq!(fs::read(temp.path().join("tree/file")).unwrap(), b"abc");

        // Not even an empty directory is replaced.
        for taken in ["tree", "empty"] {
            let _ = fs::create_dir(temp.path().join("empty"));
            let stage = StagedTree::create(target(temp.path(), taken)).unwrap();
            let error = stage.publish().unwrap_err();
            assert!(error.to_string().contains("already exists"), "{error:#}");
        }
        assert_eq!(names(temp.path()), ["empty", "tree"]);
        assert_eq!(names(&temp.path().join("tree")), ["file"]);
    }

    #[test]
    fn a_deep_and_wide_stage_is_deleted() {
        platform::raise_handle_limit();
        let temp = tempfile::tempdir().unwrap();
        let stage = StagedTree::create(target(temp.path(), "tree")).unwrap();
        let mut dir = stage.root().unwrap();
        for i in 0..5000 {
            platform::create_private_file(&dir, format!("{i}").as_ref()).unwrap();
        }
        // The path of the last directory has more than 50,000 bytes.
        let name = "d".repeat(200);
        for level in 0..256 {
            platform::create_private_file(&dir, OsStr::new("file")).unwrap();
            match platform::create_private_dir(&dir, name.as_ref()) {
                Ok(child) => dir = child,
                // AppArmor limits paths in containers to 8192 bytes, even with handles.
                Err(error) if error.kind() == io::ErrorKind::InvalidFilename => {
                    eprintln!("this system only allows {level} levels");
                    break;
                }
                Err(error) => panic!("{error}"),
            }
        }
        drop(dir);
        stage.discard().unwrap();
        assert!(names(temp.path()).is_empty());
    }

    #[cfg(unix)]
    mod unix {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        use super::*;

        fn mode(path: &Path) -> u32 {
            fs::metadata(path).unwrap().permissions().mode() & 0o777
        }

        fn set_mode(path: &Path, mode: u32) {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }

        #[test]
        fn rights() {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("new");
            let stage = staged(temp.path(), "new", "abc");
            assert_eq!(mode(&temp.path().join(&stage.name)), 0o600);
            stage.publish(Publish::NoReplace).unwrap();
            fs::write(temp.path().join("normal"), "").unwrap();
            assert_eq!(mode(&path), mode(&temp.path().join("normal")));

            set_mode(&path, 0o640);
            staged(temp.path(), "new", "def")
                .publish(Publish::ReplaceFile)
                .unwrap();
            assert_eq!(mode(&path), 0o640);

            let tree = StagedTree::create(target(temp.path(), "tree")).unwrap();
            assert_eq!(mode(&temp.path().join(&tree.name)), 0o700);
            tree.publish().unwrap();
            assert_eq!(mode(&temp.path().join("tree")), 0o700);
        }

        #[test]
        fn a_link_stays_and_its_file_is_replaced() {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path();
            fs::create_dir(path.join("sub")).unwrap();
            fs::write(path.join("sub/file"), "old").unwrap();
            symlink("sub/file", path.join("link")).unwrap();

            let error = staged(path, "link", "new")
                .publish(Publish::NoReplace)
                .unwrap_err();
            assert!(error.to_string().contains("already exists"), "{error:#}");
            assert_eq!(fs::read(path.join("sub/file")).unwrap(), b"old");

            staged(path, "link", "new")
                .publish(Publish::ReplaceFile)
                .unwrap();
            assert_eq!(fs::read(path.join("sub/file")).unwrap(), b"new");
            assert_eq!(
                fs::read_link(path.join("link")).unwrap(),
                Path::new("sub/file")
            );
            assert_eq!(names(path), ["link", "sub"]);
            assert_eq!(names(&path.join("sub")), ["file"]);
        }

        #[test]
        fn other_links_are_errors() {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path();
            fs::create_dir(path.join("dir")).unwrap();
            symlink("missing", path.join("dangling")).unwrap();
            symlink("dir", path.join("to dir")).unwrap();
            for name in ["dangling", "to dir"] {
                assert!(target(path, name).exists().unwrap());
                for how in [Publish::NoReplace, Publish::ReplaceFile] {
                    staged(path, name, "new").publish(how).unwrap_err();
                }
                let tree = StagedTree::create(target(path, name)).unwrap();
                tree.publish().unwrap_err();
            }
            assert_eq!(names(path), ["dangling", "dir", "to dir"]);
        }

        #[test]
        fn a_link_can_lead_to_another_filesystem() {
            let temp = tempfile::tempdir().unwrap();
            let Ok(other) = tempfile::tempdir_in("/dev/shm") else {
                eprintln!("skipped: no /dev/shm");
                return;
            };
            let device = |path: &Path| fs::metadata(path).unwrap().dev();
            if device(temp.path()) == device(other.path()) {
                eprintln!("skipped: /dev/shm is not another filesystem");
                return;
            }
            fs::write(other.path().join("file"), "old").unwrap();
            symlink(other.path().join("file"), temp.path().join("link")).unwrap();
            staged(temp.path(), "link", "new")
                .publish(Publish::ReplaceFile)
                .unwrap();
            assert_eq!(fs::read(other.path().join("file")).unwrap(), b"new");
            assert_eq!(names(temp.path()), ["link"]);
            assert_eq!(names(other.path()), ["file"]);
        }

        #[test]
        fn cleanup_does_not_follow_links_and_names_what_remains() {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path();
            fs::create_dir(path.join("outside")).unwrap();
            fs::write(path.join("outside/file"), "abc").unwrap();
            let stage = StagedTree::create(target(path, "tree")).unwrap();
            let staged = path.join(&stage.name);
            symlink(path.join("outside"), staged.join("link")).unwrap();
            fs::create_dir(staged.join("locked")).unwrap();
            fs::write(staged.join("locked/file"), "").unwrap();
            fs::write(staged.join("z"), "").unwrap();
            set_mode(&staged.join("locked"), 0o500);

            let result = stage.discard();
            assert_eq!(names(&path.join("outside")), ["file"]);
            // Root can delete from a read-only directory.
            if let Err(error) = result {
                let error = format!("{error:#}");
                assert!(error.contains(staged.to_str().unwrap()), "{error}");
                assert_eq!(names(&staged), ["locked"]);
                set_mode(&staged.join("locked"), 0o700);
            } else {
                assert!(!staged.exists());
            }
        }
    }
}
