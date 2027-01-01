use std::ffi::{CStr, CString, OsStr, OsString, c_int};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::fchown;
use std::path::Path;

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::fs::{
    Dir, DirBuilder, DirBuilderExt, File, MetadataExt, OpenOptions, OpenOptionsExt, Permissions,
    PermissionsExt,
};

use super::{FileId, Kind, Stamp};

/// Errors of a system or filesystem that does not have an operation.
const UNSUPPORTED: [i32; 4] = [libc::EINVAL, libc::ENOTSUP, libc::EOPNOTSUPP, libc::ENOSYS];

pub fn stamp_file(file: &File) -> io::Result<Stamp> {
    stamp(file.as_fd(), None)
}

pub fn stamp_dir(dir: &Dir) -> io::Result<Stamp> {
    stamp(dir.as_fd(), None)
}

pub fn stamp_child(parent: &Dir, name: &OsStr) -> io::Result<Stamp> {
    stamp(parent.as_fd(), Some(&c_string(name)?))
}

/// Looks at a name in the directory `fd`, or at `fd` itself.
#[allow(clippy::unnecessary_cast)] // The integer types differ between systems.
fn stamp(fd: BorrowedFd, name: Option<&CStr>) -> io::Result<Stamp> {
    #[cfg(target_os = "linux")]
    if let Some(stamp) = statx(fd, name)? {
        return Ok(stamp);
    }

    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the descriptor and the name live through the call, and `stat` has room for the result.
    let result = unsafe {
        match name {
            Some(name) => libc::fstatat(
                fd.as_raw_fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            ),
            None => libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()),
        }
    };
    check(result)?;
    // SAFETY: the call succeeded and filled the structure.
    let stat = unsafe { stat.assume_init() };
    Ok(Stamp {
        kind: kind(stat.st_mode),
        id: FileId {
            volume: stat.st_dev as u64,
            index: stat.st_ino.into(),
        },
        mount: stat.st_dev as u64,
        len: stat.st_size as u64,
        modified: (stat.st_mtime, stat.st_mtime_nsec as u32),
        changed: (stat.st_ctime, stat.st_ctime_nsec as u32),
    })
}

/// Like `stamp`, but also tells the mount. `None` if the system does not have the call.
#[cfg(target_os = "linux")]
fn statx(fd: BorrowedFd, name: Option<&CStr>) -> io::Result<Option<Stamp>> {
    let (name, flags) = match name {
        Some(name) => (name, libc::AT_SYMLINK_NOFOLLOW),
        None => (c"", libc::AT_EMPTY_PATH),
    };
    let mut statx = MaybeUninit::<libc::statx>::uninit();
    // SAFETY: the descriptor and the name live through the call, and `statx` has room for the result.
    let result = unsafe {
        libc::syscall(
            libc::SYS_statx,
            fd.as_raw_fd(),
            name.as_ptr(),
            flags | libc::AT_NO_AUTOMOUNT,
            libc::STATX_BASIC_STATS | libc::STATX_MNT_ID,
            statx.as_mut_ptr(),
        )
    };
    if result == -1 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            // Old container runtimes forbid unknown calls with EPERM. `fstatat` then has the real answer.
            Some(libc::ENOSYS | libc::EPERM) => Ok(None),
            _ => Err(error),
        };
    }
    // SAFETY: the call succeeded and filled the structure.
    let statx = unsafe { statx.assume_init() };
    let volume = libc::makedev(statx.stx_dev_major, statx.stx_dev_minor);
    Ok(Some(Stamp {
        kind: kind(statx.stx_mode.into()),
        id: FileId {
            volume,
            index: statx.stx_ino.into(),
        },
        mount: if statx.stx_mask & libc::STATX_MNT_ID == 0 {
            volume
        } else {
            statx.stx_mnt_id
        },
        len: statx.stx_size,
        modified: (statx.stx_mtime.tv_sec, statx.stx_mtime.tv_nsec),
        changed: (statx.stx_ctime.tv_sec, statx.stx_ctime.tv_nsec),
    }))
}

fn kind(mode: libc::mode_t) -> Kind {
    match mode & libc::S_IFMT {
        libc::S_IFREG => Kind::File,
        libc::S_IFDIR => Kind::Directory,
        libc::S_IFLNK => Kind::Link,
        _ => Kind::Special,
    }
}

pub fn names(dir: &Dir) -> io::Result<impl Iterator<Item = io::Result<OsString>>> {
    Ok(dir.entries()?.map(|entry| Ok(entry?.file_name())))
}

pub fn open_child_file(parent: &Dir, name: &OsStr) -> io::Result<File> {
    parent.open_with(name, no_follow().read(true))
}

pub fn open_replaced_file(parent: &Dir, name: &OsStr) -> io::Result<File> {
    parent.open_with(name, no_follow().write(true))
}

fn no_follow() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .follow(FollowSymlinks::No)
        .nonblock(true)
        .custom_flags(libc::O_NOCTTY);
    options
}

pub fn open_child_dir(parent: &Dir, name: &OsStr) -> io::Result<Dir> {
    parent.open_dir_nofollow(name)
}

pub fn create_private_file(parent: &Dir, name: &OsStr) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true).mode(0o600);
    let file = parent.open_with(name, &options)?;
    clear_access_list(file.as_fd()).inspect_err(|_| {
        let _ = parent.remove_file(name);
    })?;
    Ok(file)
}

pub fn open_dir_to_search(path: &Path) -> io::Result<Dir> {
    #[cfg(target_os = "macos")]
    const SEARCH: c_int = libc::O_SEARCH;
    #[cfg(target_os = "linux")]
    const SEARCH: c_int = libc::O_PATH;

    let path = c_string(path.as_os_str())?;
    // The standard library removes O_PATH, which musl counts as an access mode.
    // SAFETY: the path is a C string. On success the descriptor is new and belongs to us.
    let file = unsafe {
        let fd = libc::open(path.as_ptr(), SEARCH | libc::O_DIRECTORY | libc::O_CLOEXEC);
        check(fd)?;
        std::fs::File::from_raw_fd(fd)
    };
    Ok(Dir::from_std_file(file))
}

pub fn create_private_dir(parent: &Dir, name: &OsStr) -> io::Result<Dir> {
    let mut builder = DirBuilder::new();
    parent.create_dir_with(name, builder.mode(0o700))?;
    let open = || {
        let dir = open_child_dir(parent, name)?;
        // The handle of a `Dir` can be one that only finds names.
        clear_access_list(dir.open(".")?.as_fd())?;
        Ok(dir)
    };
    open().inspect_err(|_| {
        let _ = parent.remove_dir(name);
    })
}

pub fn make_private(file: &File) -> io::Result<()> {
    clear_access_list(file.as_fd())?;
    set_mode(file, 0o600)
}

/// Removes the entries that came from the parent. They could let others in, now or with a later mode.
#[cfg(target_os = "macos")]
fn clear_access_list(fd: BorrowedFd) -> io::Result<()> {
    acl::clear(fd)
}

/// As on macOS. A directory also has a list for what is created in it.
#[cfg(target_os = "linux")]
fn clear_access_list(fd: BorrowedFd) -> io::Result<()> {
    for name in [c"system.posix_acl_access", c"system.posix_acl_default"] {
        // SAFETY: the descriptor is open and the name is a C string.
        match check(unsafe { libc::fremovexattr(fd.as_raw_fd(), name.as_ptr()) }) {
            Err(error)
                if error.raw_os_error() != Some(libc::ENODATA) && !is_unsupported(&error) =>
            {
                return Err(error);
            }
            _ => {}
        }
    }
    Ok(())
}

/// The access lists of macOS, which the `libc` crate does not have.
#[cfg(target_os = "macos")]
mod acl {
    use std::ffi::{c_int, c_uint, c_void};
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd};

    unsafe extern "C" {
        fn acl_init(count: c_int) -> *mut c_void;
        fn acl_get_fd_np(fd: c_int, kind: c_uint) -> *mut c_void;
        fn acl_set_fd_np(fd: c_int, acl: *mut c_void, kind: c_uint) -> c_int;
        fn acl_free(object: *mut c_void) -> c_int;
    }
    const ACL_TYPE_EXTENDED: c_uint = 0x100;

    pub struct Acl(*mut c_void);

    impl Drop for Acl {
        fn drop(&mut self) {
            // SAFETY: the list is ours and nothing uses it after this.
            unsafe { acl_free(self.0) };
        }
    }

    /// `None` if there is no list, also if the filesystem does not have them. Fails if the list itself
    /// forbids to read it.
    pub fn get(fd: BorrowedFd) -> io::Result<Option<Acl>> {
        // SAFETY: the descriptor is open.
        let acl = unsafe { acl_get_fd_np(fd.as_raw_fd(), ACL_TYPE_EXTENDED) };
        if !acl.is_null() {
            return Ok(Some(Acl(acl)));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound || super::is_unsupported(&error) {
            Ok(None)
        } else {
            Err(error)
        }
    }

    pub fn set(fd: BorrowedFd, acl: &Acl) -> io::Result<()> {
        // SAFETY: the descriptor is open and the list is valid.
        super::check(unsafe { acl_set_fd_np(fd.as_raw_fd(), acl.0, ACL_TYPE_EXTENDED) })
    }

    pub fn clear(fd: BorrowedFd) -> io::Result<()> {
        if matches!(get(fd), Ok(None)) {
            return Ok(());
        }
        // SAFETY: the call has no conditions.
        let empty = unsafe { acl_init(1) };
        if empty.is_null() {
            return Err(io::Error::last_os_error());
        }
        set(fd, &Acl(empty))
    }
}

/// What a file gets only under its final name: on macOS an access list, because it can forbid to rename or
/// delete the file. The mode then waits too, because the list can deny what the mode allows.
#[must_use]
pub struct FinalRights {
    #[cfg(target_os = "macos")]
    list: Option<acl::Acl>,
    #[cfg(target_os = "macos")]
    mode: u32,
}

impl FinalRights {
    pub fn apply(&self, file: &File) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        if let Some(list) = &self.list {
            acl::set(file.as_fd(), list)?;
            return set_mode(file, self.mode);
        }
        let _ = file;
        Ok(())
    }

    /// Sets the mode now, or later with the list.
    fn with_mode(self, file: &File, mode: u32) -> io::Result<FinalRights> {
        #[cfg(target_os = "macos")]
        if self.list.is_some() {
            return Ok(FinalRights { mode, ..self });
        }
        set_mode(file, mode)?;
        Ok(self)
    }
}

/// Copies the extended attributes if asked, and returns the access list. `fcopyfile` could also copy the
/// list, but it leaves out inherited entries.
#[cfg(target_os = "macos")]
fn copy_attributes(from: &File, to: &File, all: bool) -> io::Result<FinalRights> {
    use std::ffi::{c_int, c_void};

    unsafe extern "C" {
        fn fcopyfile(from: c_int, to: c_int, state: *mut c_void, flags: u32) -> c_int;
    }
    const COPYFILE_XATTR: u32 = 1 << 2;

    if all {
        // SAFETY: both descriptors are open, and the call allows a missing state.
        let result = check(unsafe {
            fcopyfile(
                from.as_raw_fd(),
                to.as_raw_fd(),
                std::ptr::null_mut(),
                COPYFILE_XATTR,
            )
        });
        match result {
            Err(error) if !is_unsupported(&error) => return Err(error),
            _ => {}
        }
    }
    let list = acl::get(from.as_fd())?;
    Ok(FinalRights { list, mode: 0o600 })
}

/// Copies the access list and, if asked, the attributes of the user.
#[cfg(target_os = "linux")]
fn copy_attributes(from: &File, to: &File, all: bool) -> io::Result<FinalRights> {
    /// The most that Linux allows for a list of names and for a value.
    const MAX: usize = 64 * 1024;

    let mut names = vec![0u8; MAX];
    // SAFETY: the descriptor is open, and the pointer and length describe the buffer.
    let len = unsafe { libc::flistxattr(from.as_raw_fd(), names.as_mut_ptr().cast(), names.len()) };
    let Ok(len) = usize::try_from(len) else {
        let error = io::Error::last_os_error();
        return if is_unsupported(&error) {
            Ok(FinalRights {})
        } else {
            Err(error)
        };
    };
    let mut value = vec![];
    for name in names[..len].split_inclusive(|&byte| byte == 0) {
        let name = CStr::from_bytes_with_nul(name).map_err(io::Error::other)?;
        let bytes = name.to_bytes();
        if bytes != b"system.posix_acl_access" && !(all && bytes.starts_with(b"user.")) {
            continue;
        }
        value.resize(MAX, 0u8);
        // SAFETY: the descriptors are open, the name ends with a zero byte, and the pointers and lengths
        // describe the buffer.
        unsafe {
            let len = libc::fgetxattr(
                from.as_raw_fd(),
                name.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
            );
            let Ok(len) = usize::try_from(len) else {
                return Err(io::Error::last_os_error());
            };
            check(libc::fsetxattr(
                to.as_raw_fd(),
                name.as_ptr(),
                value.as_ptr().cast(),
                len,
                0,
            ))?;
        }
    }
    Ok(FinalRights {})
}

/// The process cannot read its umask without changing it for all threads, so an empty file shows the
/// result. This also takes default access lists and filesystems without rights into account.
pub fn set_default_rights(file: &File, parent: &Dir, probe: &OsStr) -> io::Result<FinalRights> {
    // An inherited list can forbid to inspect the file, but not through a handle that reads.
    let mut options = OpenOptions::new();
    let created = parent.open_with(probe, options.read(true).write(true).create_new(true))?;
    let rights = copy_attributes(&created, file, false);
    let mode = created.metadata().map(|metadata| metadata.mode() & 0o777);
    // An inherited list can forbid to delete the file. Filesystems without rights refuse this.
    let _ = make_private(&created);
    parent.remove_file(probe)?;
    let mode = mode?;
    match rights {
        // The list hides itself. Without it, only the user may have access.
        #[cfg(target_os = "macos")]
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            let mode = mode & 0o700;
            FinalRights { list: None, mode }.with_mode(file, mode)
        }
        rights => rights?.with_mode(file, mode),
    }
}

pub fn copy_rights(from: &File, to: &File) -> io::Result<FinalRights> {
    let (old, new) = (from.metadata()?, to.metadata()?);
    let mut mode = old.mode() & 0o777;
    if old.gid() != new.gid() && fchown(to, None, Some(old.gid())).is_err() {
        // The rights of the old group must not go to another one.
        mode &= !0o070;
    }
    if old.uid() != new.uid() {
        // Only root can do this. Everyone else becomes the owner of the new file.
        let _ = fchown(to, Some(old.uid()), None);
    }
    // Before the mode: with an access list, the rights of the group in the mode limit the list.
    copy_attributes(from, to, true)?.with_mode(to, mode)
}

fn set_mode(file: &File, mode: u32) -> io::Result<()> {
    // Filesystems without rights refuse the call even if it changes nothing.
    if file.metadata()?.mode() & 0o777 == mode {
        return Ok(());
    }
    file.set_permissions(Permissions::from_mode(mode))
}

pub fn rename_noreplace(
    from: &Dir,
    from_name: &OsStr,
    to: &Dir,
    to_name: &OsStr,
) -> io::Result<()> {
    let (from_name, to_name) = (c_string(from_name)?, c_string(to_name)?);
    // SAFETY: the descriptors and names live through the call.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            from.as_raw_fd(),
            from_name.as_ptr(),
            to.as_raw_fd(),
            to_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    // SAFETY: the descriptors and names live through the call.
    #[cfg(target_os = "macos")]
    let result = unsafe {
        libc::renameatx_np(
            from.as_raw_fd(),
            from_name.as_ptr(),
            to.as_raw_fd(),
            to_name.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    check(result).map_err(|error| {
        if is_unsupported(&error) {
            io::Error::new(io::ErrorKind::Unsupported, error)
        } else {
            error
        }
    })
}

pub fn rename_replace(from: &Dir, from_name: &OsStr, to: &Dir, to_name: &OsStr) -> io::Result<()> {
    from.rename(from_name, to, to_name)
}

pub fn remove_file(parent: &Dir, name: &OsStr) -> io::Result<()> {
    parent.remove_file(name)
}

pub fn remove_dir(parent: &Dir, name: &OsStr) -> io::Result<()> {
    parent.remove_dir(name)
}

pub fn sync_dir(dir: &Dir) -> io::Result<()> {
    // The handle of a `Dir` can be one that only finds names, which cannot be synced.
    match dir.open(".") {
        Ok(opened) => sync(opened.as_fd()),
        // A directory that the user can write to but not read.
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(error) => Err(error),
    }
}

/// `sync_all` of the standard library flushes the drive cache on macOS. That takes many milliseconds for
/// each file.
pub fn sync_file(file: &File) -> io::Result<()> {
    sync(file.as_fd())
}

#[cfg(target_os = "macos")]
pub fn sync_drive(file: &File) -> io::Result<()> {
    // SAFETY: the descriptor is open.
    match check(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) }) {
        // Not every network filesystem has it.
        Err(error) if is_unsupported(&error) || error.raw_os_error() == Some(libc::ENOTTY) => {
            sync_file(file)
        }
        result => result,
    }
}

#[cfg(not(target_os = "macos"))]
pub fn sync_drive(file: &File) -> io::Result<()> {
    sync_file(file)
}

/// Syncing each file is cheap on macOS and very slow on Linux, which can sync a filesystem instead.
pub fn finish_tree_file(file: File) -> io::Result<()> {
    if cfg!(target_os = "macos") {
        sync_file(&file)?;
    }
    close_file(file)
}

pub fn sync_tree(root: &Dir) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let opened = root.open(".")?;
        // SAFETY: the descriptor is open.
        check(unsafe { libc::syncfs(opened.as_raw_fd()) })
    }
    #[cfg(not(target_os = "linux"))]
    sync_dir(root)
}

fn sync(fd: BorrowedFd) -> io::Result<()> {
    loop {
        // SAFETY: the descriptor is open.
        match check(unsafe { libc::fsync(fd.as_raw_fd()) }) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if is_unsupported(&error) => return Ok(()),
            result => return result,
        }
    }
}

fn close_file(file: File) -> io::Result<()> {
    // SAFETY: the descriptor is open and nothing else owns it. It is closed even if the call fails, so
    // the call must not be repeated.
    check(unsafe { libc::close(file.into_raw_fd()) })
}

/// Whether the content is still in the cloud. Reading it changes the times of the file.
#[cfg(target_os = "macos")]
pub fn is_placeholder(file: &File) -> io::Result<bool> {
    use std::os::macos::fs::MetadataExt;

    const SF_DATALESS: u32 = 0x4000_0000;
    let metadata = file.try_clone()?.into_std().metadata()?;
    Ok(metadata.st_flags() & SF_DATALESS != 0)
}

#[cfg(not(target_os = "macos"))]
pub fn is_placeholder(_file: &File) -> io::Result<bool> {
    Ok(false)
}

#[cfg(target_os = "macos")]
pub fn has_extra_streams(file: &File) -> io::Result<bool> {
    // SAFETY: the name is a C string. Without a buffer the call only returns the size.
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"com.apple.ResourceFork".as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            0,
        )
    };
    match check(size as i64) {
        // EPERM means that this kind of file cannot have any, such as a `._` file on an exFAT disk. A file
        // whose access list forbids to ask gives EACCES.
        Err(error)
            if matches!(error.raw_os_error(), Some(libc::ENOATTR | libc::EPERM))
                || is_unsupported(&error) =>
        {
            Ok(false)
        }
        result => result.map(|()| size > 0),
    }
}

#[cfg(not(target_os = "macos"))]
pub fn has_extra_streams(_file: &File) -> io::Result<bool> {
    Ok(false)
}

pub fn raise_handle_limit() -> usize {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` has room for the result.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == -1 {
        // POSIX guarantees this many.
        return 20;
    }
    let before = limit.rlim_cur;
    // macOS refuses more than OPEN_MAX, whatever the hard limit says.
    let possible = if cfg!(target_os = "macos") {
        limit.rlim_max.min(10240)
    } else {
        limit.rlim_max
    };
    if possible > before {
        limit.rlim_cur = possible;
        // SAFETY: `limit` is a valid structure.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } == -1 {
            limit.rlim_cur = before;
        }
    }
    usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX)
}

fn c_string(name: &OsStr) -> io::Result<CString> {
    Ok(CString::new(name.as_bytes())?)
}

fn check(result: impl Into<i64>) -> io::Result<()> {
    if result.into() == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn is_unsupported(error: &io::Error) -> bool {
    error
        .raw_os_error()
        .is_some_and(|code| UNSUPPORTED.contains(&code))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;

    use cap_std::ambient_authority;

    use super::*;

    fn open(path: &Path) -> Dir {
        Dir::open_ambient_dir(path, ambient_authority()).unwrap()
    }

    fn name(name: &str) -> &OsStr {
        OsStr::new(name)
    }

    fn mode(path: impl AsRef<Path>) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn links_are_never_followed() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path();
        fs::write(path.join("file"), "abc").unwrap();
        fs::create_dir(path.join("dir")).unwrap();
        symlink("file", path.join("to file")).unwrap();
        symlink("dir", path.join("to dir")).unwrap();
        symlink("missing", path.join("dangling")).unwrap();
        let dir = open(path);
        for link in ["to file", "to dir", "dangling"] {
            let link = name(link);
            assert_eq!(stamp_child(&dir, link).unwrap().kind, Kind::Link);
            assert!(open_child_file(&dir, link).is_err());
            assert!(open_replaced_file(&dir, link).is_err());
            assert!(open_child_dir(&dir, link).is_err());
            for error in [
                create_private_file(&dir, link).err().unwrap(),
                create_private_dir(&dir, link).err().unwrap(),
                rename_noreplace(&dir, name("file"), &dir, link).unwrap_err(),
                rename_noreplace(&dir, name("dir"), &dir, link).unwrap_err(),
            ] {
                assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{link:?}");
            }
        }
        assert!(!path.join("missing").exists());
        remove_file(&dir, name("to file")).unwrap();
        remove_file(&dir, name("to dir")).unwrap();
        assert!(path.join("file").exists() && path.join("dir").exists());
    }

    #[test]
    fn special_files_do_not_block() {
        let temp = tempfile::tempdir().unwrap();
        let fifo = c_string(temp.path().join("fifo").as_os_str()).unwrap();
        // SAFETY: the path is a C string.
        check(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }).unwrap();
        let _socket = UnixListener::bind(temp.path().join("socket")).unwrap();
        let dir = open(temp.path());
        for special in ["fifo", "socket"] {
            let stamp = stamp_child(&dir, name(special)).unwrap();
            assert_eq!(stamp.kind, Kind::Special);
        }
        let opened = open_child_file(&dir, name("fifo")).unwrap();
        assert_eq!(stamp_file(&opened).unwrap().kind, Kind::Special);
        // While somebody reads the pipe, it opens, and the caller must check the kind.
        let replaced = open_replaced_file(&dir, name("fifo")).unwrap();
        assert_eq!(stamp_file(&replaced).unwrap().kind, Kind::Special);
        drop((opened, replaced));
        // Without a reader this is an error. But a process that another test starts right now can still have
        // the reader from above.
        if let Ok(replaced) = open_replaced_file(&dir, name("fifo")) {
            assert_eq!(stamp_file(&replaced).unwrap().kind, Kind::Special);
        }
        assert!(open_child_file(&dir, name("socket")).is_err());
    }

    #[test]
    fn private_from_the_start() {
        let temp = tempfile::tempdir().unwrap();
        let dir = open(temp.path());
        create_private_file(&dir, name("file")).unwrap();
        create_private_dir(&dir, name("dir")).unwrap();
        assert_eq!(mode(temp.path().join("file")), 0o600);
        assert_eq!(mode(temp.path().join("dir")) & 0o777, 0o700);
    }

    #[test]
    fn rights_are_copied() {
        let temp = tempfile::tempdir().unwrap();
        let dir = open(temp.path());
        let new = create_private_file(&dir, name("new")).unwrap();
        for wanted in [0o640, 0o755, 0o600] {
            fs::write(temp.path().join("old"), "").unwrap();
            fs::set_permissions(
                temp.path().join("old"),
                fs::Permissions::from_mode(wanted | 0o4000),
            )
            .unwrap();
            let old = open_replaced_file(&dir, name("old")).unwrap();
            copy_rights(&old, &new).unwrap().apply(&new).unwrap();
            assert_eq!(mode(temp.path().join("new")), wanted);
        }
    }

    #[test]
    fn read_only_files_are_not_replaced() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("old");
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        // Root can write to every file.
        if fs::OpenOptions::new().write(true).open(&path).is_ok() {
            eprintln!("skipped: this user can write to read-only files");
            return;
        }
        let error = open_replaced_file(&open(temp.path()), name("old")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn another_mount_has_another_number() {
        let root = open(Path::new("/"));
        let mounted = if cfg!(target_os = "macos") {
            "dev"
        } else {
            "proc"
        };
        let Ok(stamp) = stamp_child(&root, name(mounted)) else {
            eprintln!("skipped: /{mounted} does not exist");
            return;
        };
        let opened = stamp_dir(&open_child_dir(&root, name(mounted)).unwrap()).unwrap();
        assert_eq!(opened.mount, stamp.mount);
        assert_ne!(stamp_dir(&root).unwrap().mount, stamp.mount);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resource_forks_are_found() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("file"), "abc").unwrap();
        let dir = open(temp.path());
        let file = open_child_file(&dir, name("file")).unwrap();
        assert!(!has_extra_streams(&file).unwrap());
        // Not by a write to `file/..namedfork/rsrc`: macOS can take almost a millisecond to show that fork
        // through a handle that was open before.
        // SAFETY: the descriptor is open, the name is a C string, and the size is that of the value.
        check(unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                c"com.apple.ResourceFork".as_ptr(),
                b"fork".as_ptr().cast(),
                4,
                0,
                0,
            )
        })
        .unwrap();
        assert!(has_extra_streams(&file).unwrap());

        // Without an answer there must be an error and not a "no".
        let mut chmod = std::process::Command::new("/bin/chmod");
        let status = chmod.args(["+a", "everyone deny readextattr"]);
        assert!(
            status
                .arg(temp.path().join("file"))
                .status()
                .unwrap()
                .success()
        );
        let error = has_extra_streams(&file).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EACCES), "{error}");
    }

    /// Until its access list is there, a file must not be open to others.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_mode_waits_for_the_access_list() {
        let temp = tempfile::tempdir().unwrap();
        let dir = Dir::open_ambient_dir(temp.path(), ambient_authority()).unwrap();
        let old = temp.path().join("old");
        fs::write(&old, "").unwrap();
        fs::set_permissions(&old, fs::Permissions::from_mode(0o644)).unwrap();
        let mode = |file: &File| file.metadata().unwrap().mode() & 0o777;
        for listed in [false, true] {
            if listed {
                let mut chmod = std::process::Command::new("/bin/chmod");
                let status = chmod.args(["+a", "everyone deny execute"]).arg(&old);
                assert!(status.status().unwrap().success());
            }
            let old = dir.open("old").unwrap();
            let new = create_private_file(&dir, OsStr::new("new")).unwrap();
            let rights = copy_rights(&old, &new).unwrap();
            assert_eq!(mode(&new), if listed { 0o600 } else { 0o644 });
            assert!(acl::get(new.as_fd()).unwrap().is_none());
            rights.apply(&new).unwrap();
            assert_eq!(mode(&new), 0o644);
            assert_eq!(acl::get(new.as_fd()).unwrap().is_some(), listed);
            dir.remove_file("new").unwrap();
        }
    }
}
