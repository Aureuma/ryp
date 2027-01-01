//! cap-std finds, creates and deletes names on Windows by the path of the directory, which fails for long
//! and network paths. These functions use the native calls that take an open directory.

use std::ffi::{OsStr, OsString, c_void};
use std::fs;
use std::io;
use std::mem::offset_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use cap_std::fs::{Dir, File};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_DISPOSITION_DELETE,
    FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_INFORMATION,
    FILE_DISPOSITION_INFORMATION_EX, FILE_DISPOSITION_POSIX_SEMANTICS, FILE_INFORMATION_CLASS,
    FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION,
    FILE_SYNCHRONOUS_IO_NONALERT, FileDispositionInformation, FileDispositionInformationEx,
    FileRenameInformation, NtCreateFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
    ERROR_MORE_DATA, ERROR_NO_MORE_FILES, ERROR_NOT_SUPPORTED, ERROR_STOPPED_ON_SYMLINK, HANDLE,
    LocalFree, NTSTATUS, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    GetTokenInformation, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, TokenUser, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_FULL_DIR_INFO,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_INFO, FILE_INFO_BY_HANDLE_CLASS,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO,
    FILE_STREAM_INFO, FILE_TRAVERSE, FileAttributeTagInfo, FileBasicInfo, FileFullDirectoryInfo,
    FileFullDirectoryRestartInfo, FileIdInfo, FileStandardInfo, FileStreamInfo,
    GetFileInformationByHandle, GetFileInformationByHandleEx, GetVolumeInformationByHandleW,
    SYNCHRONIZE, WRITE_DAC,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::SystemServices::{
    FILE_PERSISTENT_ACLS, IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_DEDUP, IO_REPARSE_TAG_HSM,
    IO_REPARSE_TAG_HSM2, IO_REPARSE_TAG_ONEDRIVE, IO_REPARSE_TAG_PROJFS, IO_REPARSE_TAG_SIS,
    IO_REPARSE_TAG_WIM, IO_REPARSE_TAG_WOF,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{FileId, Kind, Stamp};

/// Set in the tag of every reparse point that stands for another name.
const NAME_SURROGATE: u32 = 0x2000_0000;

/// The cloud tag has sixteen variants, which differ in these bits.
const CLOUD_VARIANT: u32 = 0xF000;

/// Without this, the system would create what a dangling link points to.
const CREATE_NO_FOLLOW: u32 = FILE_OPEN_REPARSE_POINT;

const DIR_ACCESS: u32 = FILE_GENERIC_READ | FILE_TRAVERSE;

pub fn stamp_file(file: &File) -> io::Result<Stamp> {
    stamp(file)
}

pub fn stamp_dir(dir: &Dir) -> io::Result<Stamp> {
    stamp(dir)
}

pub fn stamp_child(parent: &Dir, name: &OsStr) -> io::Result<Stamp> {
    stamp(&nt_open(
        parent,
        name,
        FILE_READ_ATTRIBUTES,
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT,
        null(),
    )?)
}

fn stamp(handle: &impl AsRawHandle) -> io::Result<Stamp> {
    let basic: FILE_BASIC_INFO = query(handle, FileBasicInfo)?;
    let standard: FILE_STANDARD_INFO = query(handle, FileStandardInfo)?;
    let id = file_id(handle)?;
    Ok(Stamp {
        kind: kind(handle, basic.FileAttributes)?,
        id,
        mount: id.volume,
        len: standard.EndOfFile.cast_unsigned(),
        modified: unix_time(basic.LastWriteTime),
        changed: unix_time(basic.ChangeTime),
    })
}

fn kind(handle: &impl AsRawHandle, attributes: u32) -> io::Result<Kind> {
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        let info: FILE_ATTRIBUTE_TAG_INFO = query(handle, FileAttributeTagInfo)?;
        if info.ReparseTag & NAME_SURROGATE != 0 {
            return Ok(Kind::Link);
        }
        if !is_ordinary(info.ReparseTag) {
            return Ok(Kind::Special);
        }
    }
    Ok(if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        Kind::Directory
    } else {
        Kind::File
    })
}

/// Whether a reparse point is a file or directory whose content a filter of the system supplies, from
/// the cloud or from a compact form.
fn is_ordinary(tag: u32) -> bool {
    matches!(
        tag,
        IO_REPARSE_TAG_ONEDRIVE
            | IO_REPARSE_TAG_PROJFS
            | IO_REPARSE_TAG_WOF
            | IO_REPARSE_TAG_WIM
            | IO_REPARSE_TAG_DEDUP
            | IO_REPARSE_TAG_SIS
            | IO_REPARSE_TAG_HSM
            | IO_REPARSE_TAG_HSM2
    ) || tag & !CLOUD_VARIANT == IO_REPARSE_TAG_CLOUD
}

fn file_id(handle: &impl AsRawHandle) -> io::Result<FileId> {
    if let Ok(info) = query::<FILE_ID_INFO>(handle, FileIdInfo) {
        return Ok(FileId {
            volume: info.VolumeSerialNumber,
            index: u128::from_le_bytes(info.FileId.Identifier),
        });
    }
    // FAT and some network filesystems only have the short form.
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open and `info` has room for the result.
    check(unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) })?;
    Ok(FileId {
        volume: info.dwVolumeSerialNumber.into(),
        index: u128::from(info.nFileIndexHigh) << 32 | u128::from(info.nFileIndexLow),
    })
}

/// Converts from units of 100 nanoseconds since 1601.
fn unix_time(time: i64) -> (i64, u32) {
    const SECOND: i64 = 10_000_000;
    const SECONDS_TO_1970: i64 = 11_644_473_600;
    (
        time.div_euclid(SECOND) - SECONDS_TO_1970,
        time.rem_euclid(SECOND) as u32 * 100,
    )
}

/// Lists by handle. The position belongs to the handle, so only one list of a directory can be read at a
/// time.
pub fn names(dir: &Dir) -> io::Result<impl Iterator<Item = io::Result<OsString>>> {
    Ok(Names {
        dir,
        buffer: vec![0; 8 * 1024],
        entry: None,
        started: false,
        done: false,
    })
}

struct Names<'a> {
    dir: &'a Dir,
    /// Entries of variable length, aligned to eight bytes.
    buffer: Vec<u64>,
    /// Offset of the next entry in the buffer.
    entry: Option<usize>,
    started: bool,
    done: bool,
}

impl Names<'_> {
    /// Reads more entries. Returns false after the last one.
    fn fill(&mut self) -> io::Result<bool> {
        let class = if self.started {
            FileFullDirectoryInfo
        } else {
            FileFullDirectoryRestartInfo
        };
        self.started = true;
        // SAFETY: the handle is open and the size is that of the buffer.
        let result = check(unsafe {
            GetFileInformationByHandleEx(
                self.dir.as_raw_handle(),
                class,
                self.buffer.as_mut_ptr().cast(),
                size_of_val(self.buffer.as_slice()) as u32,
            )
        });
        match result {
            Ok(()) => {
                self.entry = Some(0);
                Ok(true)
            }
            Err(error) if is(&error, &[ERROR_NO_MORE_FILES, ERROR_FILE_NOT_FOUND]) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn read(&mut self, offset: usize) -> OsString {
        // SAFETY: the system wrote a complete entry at this aligned offset, with the name inside the
        // buffer.
        let (next, name) = unsafe {
            let entry = self
                .buffer
                .as_ptr()
                .byte_add(offset)
                .cast::<FILE_FULL_DIR_INFO>();
            let name = (&raw const (*entry).FileName).cast::<u16>();
            let len = (*entry).FileNameLength as usize / 2;
            (
                (*entry).NextEntryOffset as usize,
                OsString::from_wide(std::slice::from_raw_parts(name, len)),
            )
        };
        self.entry = (next != 0).then_some(offset + next);
        name
    }
}

impl Iterator for Names<'_> {
    type Item = io::Result<OsString>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.done {
            if let Some(offset) = self.entry {
                let name = self.read(offset);
                if name != "." && name != ".." {
                    return Some(Ok(name));
                }
                continue;
            }
            match self.fill() {
                Ok(more) => self.done = !more,
                Err(error) => {
                    self.done = true;
                    return Some(Err(error));
                }
            }
        }
        None
    }
}

pub fn open_child_file(parent: &Dir, name: &OsStr) -> io::Result<File> {
    open_child(parent, name, FILE_GENERIC_READ, FILE_NON_DIRECTORY_FILE).map(File::from_std)
}

pub fn open_replaced_file(parent: &Dir, name: &OsStr) -> io::Result<File> {
    open_child(parent, name, FILE_GENERIC_WRITE, FILE_NON_DIRECTORY_FILE).map(File::from_std)
}

pub fn open_child_dir(parent: &Dir, name: &OsStr) -> io::Result<Dir> {
    open_child(parent, name, DIR_ACCESS, FILE_DIRECTORY_FILE).map(Dir::from_std_file)
}

/// Opens something that is not a link.
fn open_child(parent: &Dir, name: &OsStr, access: u32, options: u32) -> io::Result<fs::File> {
    let no_follow = options | FILE_OPEN_REPARSE_POINT;
    let file = nt_open(parent, name, access, FILE_OPEN, no_follow, null())?;
    let basic: FILE_BASIC_INFO = query(&file, FileBasicInfo)?;
    if basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(file);
    }
    match kind(&file, basic.FileAttributes)? {
        Kind::Link => Err(os_error(ERROR_STOPPED_ON_SYMLINK)),
        Kind::Special => Ok(file),
        // This handle bypasses the filter that supplies the content. It could read zeros instead of the
        // file, so open it normally and make sure that the name still means the same.
        Kind::File | Kind::Directory => {
            let opened = nt_open(parent, name, access, FILE_OPEN, options, null())?;
            if file_id(&opened)? == file_id(&file)? {
                Ok(opened)
            } else {
                Err(io::Error::other("it was replaced while it was opened"))
            }
        }
    }
}

pub fn create_private_file(parent: &Dir, name: &OsStr) -> io::Result<File> {
    nt_open(
        parent,
        name,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC,
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE | CREATE_NO_FOLLOW,
        private_descriptor(false)?,
    )
    .map_err(|error| taken(parent, name, error))
    .map(File::from_std)
}

pub fn create_private_dir(parent: &Dir, name: &OsStr) -> io::Result<Dir> {
    nt_open(
        parent,
        name,
        DIR_ACCESS,
        FILE_CREATE,
        FILE_DIRECTORY_FILE | CREATE_NO_FOLLOW,
        private_descriptor(true)?,
    )
    .map_err(|error| taken(parent, name, error))
    .map(Dir::from_std_file)
}

pub fn make_private(file: &File) -> io::Result<()> {
    set_private_acl(file, PROTECTED_DACL_SECURITY_INFORMATION)
}

/// Windows sets all rights before the rename.
#[must_use]
pub struct FinalRights;

impl FinalRights {
    pub fn apply(&self, _file: &File) -> io::Result<()> {
        Ok(())
    }
}

/// Windows denies the access if the name belongs to something of another kind.
fn taken(parent: &Dir, name: &OsStr, error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::PermissionDenied && stamp_child(parent, name).is_ok() {
        io::Error::new(io::ErrorKind::AlreadyExists, error)
    } else {
        error
    }
}

/// A security descriptor that gives everything to the current user, nothing to others, and inherits
/// nothing. Its content is built once and stays valid.
fn private_descriptor(directory: bool) -> io::Result<*const c_void> {
    static DESCRIPTORS: [OnceLock<Box<[u64]>>; 2] = [OnceLock::new(), OnceLock::new()];
    let cell = &DESCRIPTORS[usize::from(directory)];
    if cell.get().is_none() {
        let inherit = if directory { "OICI" } else { "" };
        let text = format!("D:P(A;{inherit};FA;;;{})\0", user_sid()?);
        let text: Vec<u16> = text.encode_utf16().collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        let mut size = 0;
        // SAFETY: the text ends with a zero. On success the result has `size` bytes, which fit into the
        // copy, and belongs to us.
        let copy = unsafe {
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                &mut size,
            ))?;
            let mut copy = vec![0u64; (size as usize).div_ceil(8)].into_boxed_slice();
            descriptor
                .cast::<u8>()
                .copy_to_nonoverlapping(copy.as_mut_ptr().cast(), size as usize);
            LocalFree(descriptor);
            copy
        };
        // Another thread can be first with the same content.
        let _ = cell.set(copy);
    }
    Ok(cell.wait().as_ptr().cast())
}

fn user_sid() -> io::Result<String> {
    let mut token: HANDLE = null_mut();
    // SAFETY: `token` has room for the handle.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    // SAFETY: the call succeeded, so the handle is open and belongs to us.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };

    // The longest identifier has 68 bytes.
    let mut buffer = [0u64; 32];
    let mut size = 0;
    let mut text = null_mut();
    // SAFETY: the buffer is aligned and has the given size. On success it starts with a TOKEN_USER that
    // points into the buffer, and `text` is a string that ends with a zero and belongs to us.
    unsafe {
        check(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut size,
        ))?;
        let user = buffer.as_ptr().cast::<TOKEN_USER>();
        check(ConvertSidToStringSidW((*user).User.Sid, &mut text))?;
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        Ok(sid)
    }
}

/// Lets the file inherit the rights of its directory again. The right of its owner stays, so that the
/// file is usable even if there is nothing to inherit.
pub fn set_default_rights(file: &File, _parent: &Dir, _probe: &OsStr) -> io::Result<FinalRights> {
    set_private_acl(file, UNPROTECTED_DACL_SECURITY_INFORMATION)?;
    Ok(FinalRights)
}

fn set_private_acl(file: &File, protection: u32) -> io::Result<()> {
    let descriptor = private_descriptor(false)?;
    let (mut present, mut defaulted) = (0, 0);
    let mut acl = null_mut();
    // SAFETY: the descriptor is valid and never freed.
    check(unsafe {
        GetSecurityDescriptorDacl(
            descriptor.cast_mut(),
            &mut present,
            &mut acl,
            &mut defaulted,
        )
    })?;
    set_acl(file, acl, protection)
}

pub fn copy_rights(from: &File, to: &File) -> io::Result<FinalRights> {
    let mut acl = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the handle is open and may read its rights, and unwanted results are null.
    let code = unsafe {
        GetSecurityInfo(
            from.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        )
    };
    if code != 0 {
        return Err(os_error(code));
    }
    let (mut control, mut revision) = (0, 0);
    // SAFETY: the descriptor is valid until it is freed below.
    let result =
        check(unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) })
            .and_then(|()| {
                let protection = if control & SE_DACL_PROTECTED != 0 {
                    PROTECTED_DACL_SECURITY_INFORMATION
                } else {
                    UNPROTECTED_DACL_SECURITY_INFORMATION
                };
                set_acl(to, acl, protection)
            });
    // SAFETY: the descriptor belongs to us, and `acl`, which points into it, is not used any more.
    unsafe { LocalFree(descriptor) };
    result.map(|()| FinalRights)
}

fn set_acl(file: &File, acl: *const ACL, protection: u32) -> io::Result<()> {
    let mut flags = 0;
    // SAFETY: the handle is open and unwanted results are null.
    check(unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            null_mut(),
            0,
        )
    })?;
    if flags & FILE_PERSISTENT_ACLS == 0 {
        return Ok(());
    }
    // SAFETY: the handle is open and may change its rights, and the caller keeps the list valid.
    let code = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | protection,
            null_mut(),
            null_mut(),
            acl,
            null(),
        )
    };
    if code == 0 {
        Ok(())
    } else {
        Err(os_error(code))
    }
}

pub fn rename_noreplace(
    from: &Dir,
    from_name: &OsStr,
    to: &Dir,
    to_name: &OsStr,
) -> io::Result<()> {
    rename(from, from_name, to, to_name, false).map_err(|error| {
        if is_unsupported(&error) {
            io::Error::new(io::ErrorKind::Unsupported, error)
        } else {
            error
        }
    })
}

pub fn rename_replace(from: &Dir, from_name: &OsStr, to: &Dir, to_name: &OsStr) -> io::Result<()> {
    rename(from, from_name, to, to_name, true)
}

fn rename(
    from: &Dir,
    from_name: &OsStr,
    to: &Dir,
    to_name: &OsStr,
    replace: bool,
) -> io::Result<()> {
    let file = nt_open(
        from,
        from_name,
        DELETE,
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT,
        null(),
    )?;
    let name: Vec<u16> = to_name.encode_wide().collect();
    let name_bytes = size_of_val(name.as_slice());
    let size = (offset_of!(FILE_RENAME_INFORMATION, FileName) + name_bytes)
        .max(size_of::<FILE_RENAME_INFORMATION>());
    let mut buffer = vec![0u64; size.div_ceil(8)];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // SAFETY: the buffer is aligned and has room for the structure and the name after it.
    unsafe {
        (*info).Anonymous.ReplaceIfExists = replace.into();
        // Network filesystems want no directory for a rename in the same one.
        // Some have no file IDs and always return zero.
        let (from_id, to_id) = (file_id(from)?, file_id(to)?);
        let same = std::ptr::eq(from, to) || (from_id == to_id && from_id.index != 0);
        (*info).RootDirectory = if same { null_mut() } else { to.as_raw_handle() };
        (*info).FileNameLength = name_bytes as u32;
        (&raw mut (*info).FileName)
            .cast::<u16>()
            .copy_from_nonoverlapping(name.as_ptr(), name.len());
    }
    set_information(&file, info.cast(), size, FileRenameInformation)
}

pub fn remove_file(parent: &Dir, name: &OsStr) -> io::Result<()> {
    remove(parent, name)
}

pub fn remove_dir(parent: &Dir, name: &OsStr) -> io::Result<()> {
    remove(parent, name)
}

/// Deletes a file, a link of any kind or an empty directory.
fn remove(parent: &Dir, name: &OsStr) -> io::Result<()> {
    let options = FILE_OPEN_REPARSE_POINT;
    let file = nt_open(parent, name, DELETE, FILE_OPEN, options, null())?;
    // The name disappears now, not when the last handle is closed.
    let now = FILE_DISPOSITION_INFORMATION_EX {
        Flags: FILE_DISPOSITION_DELETE
            | FILE_DISPOSITION_POSIX_SEMANTICS
            | FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE,
    };
    let result = set_information(
        &file,
        (&raw const now).cast(),
        size_of_val(&now),
        FileDispositionInformationEx,
    );
    match result {
        Err(error) if is_unsupported(&error) => {
            let on_close = FILE_DISPOSITION_INFORMATION { DeleteFile: 1 };
            set_information(
                &file,
                (&raw const on_close).cast(),
                size_of_val(&on_close),
                FileDispositionInformation,
            )
        }
        result => result,
    }
}

/// NTFS logs renames, and only an administrator could flush more than that.
pub fn sync_dir(_dir: &Dir) -> io::Result<()> {
    Ok(())
}

pub fn sync_file(file: &File) -> io::Result<()> {
    file.sync_all()
}

pub fn sync_drive(file: &File) -> io::Result<()> {
    // Needs a handle that may write. `sync_file` has already flushed the drive for this content.
    let _ = file;
    Ok(())
}

/// Windows reports errors of a write when it is made or synced. A sync for each file would take many
/// milliseconds.
pub fn finish_tree_file(file: File) -> io::Result<()> {
    drop(file);
    Ok(())
}

pub fn sync_tree(_root: &Dir) -> io::Result<()> {
    Ok(())
}

/// Whether the content is still in the cloud. Reading it changes the times of the file.
pub fn is_placeholder(file: &File) -> io::Result<bool> {
    let basic: FILE_BASIC_INFO = query(file, FileBasicInfo)?;
    let recalled = FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        | FILE_ATTRIBUTE_RECALL_ON_OPEN
        | FILE_ATTRIBUTE_OFFLINE;
    Ok(basic.FileAttributes & recalled != 0)
}

pub fn has_extra_streams(file: &File) -> io::Result<bool> {
    /// The mark of a downloaded file. A copy does not need it.
    const DOWNLOAD_MARK: &str = ":Zone.Identifier:$DATA";

    let mut buffer = [0u64; 128];
    // SAFETY: the handle is open and the size is that of the buffer.
    let result = check(unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStreamInfo,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
        )
    });
    match result {
        Err(error) if is(&error, &[ERROR_MORE_DATA]) => return Ok(true),
        // FAT has no streams. The other code means an empty list.
        Err(error) if is_unsupported(&error) || is(&error, &[ERROR_HANDLE_EOF]) => {
            return Ok(false);
        }
        result => result?,
    }
    // The first entry is the content of the file.
    let mut entry = buffer.as_ptr().cast::<FILE_STREAM_INFO>();
    loop {
        // SAFETY: the system filled the buffer with entries, each at the offset that the one before it
        // names, and `StreamNameLength` bytes of a name in each.
        let name = unsafe {
            let next = (*entry).NextEntryOffset;
            if next == 0 {
                return Ok(false);
            }
            entry = entry.byte_add(next as usize);
            let units = (*entry).StreamNameLength as usize / size_of::<u16>();
            std::slice::from_raw_parts((&raw const (*entry).StreamName).cast::<u16>(), units)
        };
        if String::from_utf16_lossy(name) != DOWNLOAD_MARK {
            return Ok(true);
        }
    }
}

/// Windows has no limit to raise. A process can have 16 million handles.
pub fn raise_handle_limit() -> usize {
    1 << 24
}

/// Opens or creates one name in a directory. `descriptor` is null or a valid security descriptor.
fn nt_open(
    parent: &Dir,
    name: &OsStr,
    access: u32,
    disposition: u32,
    options: u32,
    descriptor: *const c_void,
) -> io::Result<fs::File> {
    let mut name: Vec<u16> = name.encode_wide().collect();
    let bytes = u16::try_from(size_of_val(name.as_slice()))
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidFilename))?;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: descriptor.cast(),
        SecurityQualityOfService: null(),
    };
    let mut handle: HANDLE = null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: all structures and the text of the name live through the call.
    nt_check(unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
            &attributes,
            &mut status_block,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            disposition,
            options | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    })?;
    // SAFETY: the call succeeded, so the handle is open and belongs to us.
    Ok(unsafe { fs::File::from_raw_handle(handle) })
}

/// Reads a structure of fixed size that belongs to `class`.
fn query<T: Default>(handle: &impl AsRawHandle, class: FILE_INFO_BY_HANDLE_CLASS) -> io::Result<T> {
    let mut info = T::default();
    // SAFETY: the handle is open and the size is that of the structure.
    check(unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw_handle(),
            class,
            (&raw mut info).cast(),
            size_of::<T>() as u32,
        )
    })?;
    Ok(info)
}

/// `info` points to `size` valid bytes that belong to `class`.
fn set_information(
    file: &fs::File,
    info: *const c_void,
    size: usize,
    class: FILE_INFORMATION_CLASS,
) -> io::Result<()> {
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open, and the callers in this file pass matching pointers and sizes.
    nt_check(unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut status_block,
            info,
            size as u32,
            class,
        )
    })
}

fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn nt_check(status: NTSTATUS) -> io::Result<()> {
    if status >= 0 {
        Ok(())
    } else {
        // SAFETY: the function only translates a number.
        Err(os_error(unsafe { RtlNtStatusToDosError(status) }))
    }
}

fn os_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code.cast_signed())
}

fn is(error: &io::Error, codes: &[u32]) -> bool {
    error
        .raw_os_error()
        .is_some_and(|code| codes.contains(&code.cast_unsigned()))
}

fn is_unsupported(error: &io::Error) -> bool {
    is(
        error,
        &[
            ERROR_INVALID_FUNCTION,
            ERROR_INVALID_PARAMETER,
            ERROR_NOT_SUPPORTED,
        ],
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use cap_std::ambient_authority;

    use super::*;

    fn open(path: &Path) -> Dir {
        Dir::open_ambient_dir(path, ambient_authority()).unwrap()
    }

    #[test]
    fn redirections_are_links_and_placeholders_are_not() {
        for tag in [IO_REPARSE_TAG_CLOUD, 0x9000_101A, 0x9000_F01A] {
            assert!(is_ordinary(tag) && tag & NAME_SURROGATE == 0);
        }
        // An app execution alias and a Unix socket.
        for tag in [0x8000_001B, 0x8000_0023] {
            assert!(!is_ordinary(tag));
        }
        assert_eq!(unix_time(116_444_736_000_000_001), (0, 100));
    }

    #[test]
    fn junctions_are_never_followed() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir(temp.path().join("dir")).unwrap();
        fs::write(temp.path().join("dir/file"), "abc").unwrap();
        let made = Command::new("cmd")
            .args(["/C", "mklink", "/J", "junction", "dir"])
            .current_dir(temp.path())
            .output()
            .unwrap();
        assert!(made.status.success());
        let (dir, junction) = (open(temp.path()), OsStr::new("junction"));
        assert_eq!(stamp_child(&dir, junction).unwrap().kind, Kind::Link);
        assert!(open_child_dir(&dir, junction).is_err());
        fs::rename(temp.path().join("dir"), temp.path().join("moved")).unwrap();
        for error in [
            create_private_dir(&dir, junction).err().unwrap(),
            create_private_file(&dir, junction).err().unwrap(),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        }
        assert!(!temp.path().join("dir").exists());
        fs::rename(temp.path().join("moved"), temp.path().join("dir")).unwrap();
        remove_file(&dir, junction).unwrap();
        assert!(temp.path().join("dir/file").exists());
    }

    #[test]
    fn private_files_inherit_nothing_until_they_are_published() {
        let temp = tempfile::tempdir().unwrap();
        let dir = open(temp.path());
        let file = create_private_file(&dir, OsStr::new("file")).unwrap();
        let inherited = || {
            let output = Command::new("icacls")
                .arg(temp.path().join("file"))
                .output()
                .unwrap();
            String::from_utf8_lossy(&output.stdout).contains("(I)")
        };
        assert!(!inherited());
        set_default_rights(&file, &dir, OsStr::new("probe"))
            .unwrap()
            .apply(&file)
            .unwrap();
        assert!(inherited());
        let copy = create_private_file(&dir, OsStr::new("copy")).unwrap();
        copy_rights(&copy, &file).unwrap().apply(&file).unwrap();
        assert!(!inherited());
    }

    #[test]
    fn alternate_streams_are_found() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("file"), "abc").unwrap();
        let dir = open(temp.path());
        let file = open_child_file(&dir, OsStr::new("file")).unwrap();
        assert!(!has_extra_streams(&file).unwrap());
        fs::write(temp.path().join("file:extra"), "abc").unwrap();
        assert!(has_extra_streams(&file).unwrap());
    }
}
