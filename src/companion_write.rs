//! VibeCopy-cli.exe's writer half (contract 2, F19-F23): `apply` (and `start apply`), `resume`,
//! `discard`, `undo` and `history` of the companion's own copy runs. The table, `plan`, `queue` and
//! the background plumbing are `companion.rs`'s; this module carries out a saved plan.
//!
//! THE PLAN BINDS, apply re-proves. A plan file is input: read capped from the app's own plans
//! folder held as itself, by its id only, format 2 only, at most 30 days old, applied once (a mark
//! `<plan>.applied` made no-replace before the first change). Then every source root and the
//! destination are judged again by the plan's own judge (the path rule, every step looked at as
//! itself) and walked by the guard (`walk`, junctions onto a local disk judged by their target),
//! and their identities compared with the plan's (`source_ids`, `dest_id`, `dest_volume`); the
//! refused combinations (inside a source, the same folder, VibeCopy's own folders, system folders)
//! are judged again on the folders themselves; the free space is measured again. A destination or
//! source on a share or a mapped drive is `needs_window`: the walk that makes the by-handle copy
//! possible is for this PC's own disks. Per row, right before it is done: the source file opened as
//! itself must be the plan's file (identity, size, modified time), and the target must be what the
//! plan saw (absent: still absent; a file to replace: the same identity, size and time), else the
//! row is `changed` and nothing is done to it. A row replaces a file only under the plan's own
//! answer for that row; a plan with an `ask` row is `needs_window`.
//!
//! NEVER THROUGH A LINK, NEVER OUTSIDE. Every folder of the destination tree is reached from the
//! destination folder's handle (the guard's walk, identity compared with the plan's) by relative
//! opens of each name as itself (FILE_OPEN_REPARSE_POINT): a link of any kind met there is
//! `blocked`, never followed. Every folder made, every temporary file, every rename and every
//! delete is relative to a handle held on its folder (`NtCreateFile` with `RootDirectory`,
//! `FileRenameInformation` with `RootDirectory`, `FileDispositionInfo` on the file's own handle),
//! never a path again. Names come from the source listing: a reserved device name, a trailing dot or
//! space, a colon, a control character or over 255 characters is `not_done` / `bad_name`, never
//! fixed up. Source files are opened as themselves too (a link, an online-only placeholder and an
//! encrypted file are not copied: `changed`, `online_only`, `encrypted`) and read shared every way,
//! so the person keeps using them.
//!
//! ATOMIC PER FILE. A file is copied into `.vibecopy-<run>-<16 random hex>.part` made new
//! (FILE_CREATE) by the destination folder's handle, its name written to the run's journal BEFORE it
//! is made; the bytes, then every alternate data stream (as the window's engine carries them:
//! the Mark of the Web among them), then the source's attributes (read-only, hidden, system,
//! archive, not-indexed) and modified time. The source is looked at again through its handle: one
//! that changed while it was read is `changed_while_reading` and the temporary file goes. With
//! verify both are hashed (`verify::hash_open`, the window's SHA-256 stream; the copy read past the
//! cache once flushed, as the window reads it). Then the temporary file is renamed into place by
//! its handle: never replacing for a new file; for a replace, the target is opened as itself and
//! held against writers, compared with the plan once more, and replaced in one step
//! (FileRenameInformationEx, POSIX semantics, read-only ignored): the window's one-step replace
//! (`copy::replace`), no copy of the old file kept. A kill at any point
//! leaves at most temporary files the journal names; `resume`, `discard` and `undo` remove them
//! first (only a regular file with one name, and the identity the journal recorded when it has one).
//!
//! A MOVE is copy, verify (on by default), place, then delete the original: only when the window's
//! own rule says so (`move_::may_delete_source`: copied, placed, size and time equal, hashed alike
//! when verify is on, and the original unchanged since it was read, looked at again on a handle
//! opened for deleting it). An original that cannot go is said (`source_kept`); the copy stays.
//! Emptied source folders are removed only when empty and only when they are the plan's folders
//! by identity. Always copy then delete, also on one drive (the window renames there).
//!
//! THE RUN RECORD is the truth for undo, resume and discard: `<local_data>\copies\<run>.json` (the
//! run's head, rewritten whole by the guard's own-folder writer) and `<run>.log<N>` (one journal per
//! attempt, appended line by line, each line written before or after the change it records as its
//! kind says), the folder held as itself (`guard::own_folder`); `<run>.lock` held by the process
//! working on the run (apply, resume, discard and undo take it, or answer busy); `dest-<id>.lock`
//! per destination folder the run writes into (the destination and every folder it merges into),
//! so two runs never write into one folder at once, by identity. `undo` removes only what the
//! journal says this run made (files and folders, each with the identity it was made with), never a
//! file that was there before, never a file changed since; it is refused for moves and for plans
//! whose rule replaces.

// Core's `Failure` is the error of every step here, handed straight on to the document (core's
// own shape, some 180 bytes): boxing it per call would only move the copy.
#![allow(clippy::result_large_err)]

use crate::cli_core::{self as core, Failure, J};
use crate::cli_guard::{self as guard, Checked, OwnFolder, Protected, Refusal};
use crate::companion::{self as comp, Judge, PlanFile, Refused, Services, SessionPlaces, What};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use windows_sys::Win32::Foundation::HANDLE;

/// An object, keys in the order given.
macro_rules! obj {
    ($($k:literal : $v:expr),* $(,)?) => { J::obj(vec![$(($k, J::from($v))),*]) };
}

// ---------- limits ----------

/// The run record's folder below the app's local data folder.
pub const COPIES: &str = "copies";
/// The run head's format.
pub const HEAD_FORMAT: u32 = 1;
/// The largest plan file read (200 000 rows of long paths).
pub const PLAN_CAP: u64 = 256 << 20;
/// The largest run head read.
pub const HEAD_CAP: u64 = 1 << 20;
/// The most journal bytes of one run read (all its attempts together).
pub const JOURNAL_CAP: u64 = 256 << 20;
/// Runs `history` lists by default.
pub const HISTORY_LIMIT: usize = 20;
/// Rows apply lists by default (rows not done first).
pub const ITEMS_LIMIT: usize = 200;
/// Bytes per read and write of one copy.
const CHUNK: usize = 1 << 20;
/// How long a foreground apply or resume may run by default, and at most (`--max`); a background
/// one (`start`) may run up to a day (F25).
pub const FOREGROUND_MAX: Duration = Duration::from_secs(600);
pub const FOREGROUND_DEFAULT: Duration = Duration::from_secs(110);
pub const BACKGROUND_MAX: Duration = Duration::from_secs(86_400);
/// How old a plan may be to be applied.
const PLAN_DAYS_MS: i64 = 30 * 86_400_000;
/// Run records kept this long (the copies folder's prune, at each new run).
const KEEP_DAYS: u64 = 90;
/// The longest relative path a run file's `current` holds (characters).
pub const CURRENT_CAP: usize = 1024;

// ---------- by-handle operations on the person's files ----------

const FILE_OPEN: u32 = 1;
const FILE_CREATE: u32 = 2;
const DIRECTORY_FILE: u32 = 0x1;
const NON_DIRECTORY_FILE: u32 = 0x40;
const SYNCHRONOUS: u32 = 0x20;
const OPEN_REPARSE: u32 = 0x0020_0000;

const SHARE_ALL: u32 = 7;
/// Readers and deleters, never another writer: a target held for a replace.
const SHARE_READ_DELETE: u32 = 1 | 4;

const READ_ATTRS: u32 = 0x80;
const WRITE_ATTRS: u32 = 0x100;
const LIST: u32 = 1;
const TRAVERSE: u32 = 0x20;
const SYNC: u32 = 0x0010_0000;
const DELETE: u32 = 0x0001_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

const A_READONLY: u32 = 0x1;
const A_HIDDEN: u32 = 0x2;
const A_SYSTEM: u32 = 0x4;
const A_DIRECTORY: u32 = 0x10;
const A_ARCHIVE: u32 = 0x20;
const A_NORMAL: u32 = 0x80;
const A_REPARSE: u32 = 0x400;
const A_NOT_INDEXED: u32 = 0x2000;
const A_ENCRYPTED: u32 = 0x4000;
const SURROGATE: u32 = 0x2000_0000;
/// The attributes a copied file carries over (the window's engine carries these; compression, sparseness and
/// encryption are the destination's or refused).
const KEEP_FILE: u32 = A_READONLY | A_HIDDEN | A_SYSTEM | A_ARCHIVE | A_NOT_INDEXED;
/// The attributes a made folder carries over (the window's `copy::copy_dir_attributes`).
const KEEP_DIR: u32 = A_HIDDEN | A_SYSTEM | A_NOT_INDEXED;

const ST_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
const ST_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;
const ST_COLLISION: i32 = 0xC000_0035_u32 as i32;
const ST_SHARING: i32 = 0xC000_0043_u32 as i32;
const ST_DENIED: i32 = 0xC000_0022_u32 as i32;
const ST_DELETE_PENDING: i32 = 0xC000_0056_u32 as i32;
const ST_NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;
const ST_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32 as i32;
const ST_NAME_INVALID: i32 = 0xC000_0033_u32 as i32;

fn raw(h: &OwnedHandle) -> HANDLE {
    h.as_raw_handle() as HANDLE
}

fn dos(status: i32) -> i32 {
    // SAFETY: a plain conversion of a status code.
    unsafe { windows_sys::Win32::Foundation::RtlNtStatusToDosError(status) as i32 }
}

fn status_io(status: i32) -> std::io::Error {
    std::io::Error::from_raw_os_error(dos(status))
}

/// Whether a name may be opened relative to a folder handle: ONE plain name by the guard's rule
/// (`check_new_name`: no separator, no colon, no device name, no trailing dot or space, at most 255
/// characters; a shell file's name is a plain name here: the person's `desktop.ini` is copied as
/// the window copies it), so a name can never reach past its folder (COPYW-N-1); or a named data
/// stream `:name:$DATA` relative to a FILE's handle (`streams`).
fn one_name(name: &[u16]) -> bool {
    let n = OsString::from_wide(name);
    if name.first() == Some(&u16::from(b':')) {
        let t = String::from_utf16_lossy(name);
        return t.ends_with(":$DATA") && t.len() > 7 && !name.iter().any(|&c| c == u16::from(b'\\') || c == u16::from(b'/') || c < 32);
    }
    matches!(guard::check_new_name(&n), Ok(()) | Err(Refusal::ShellFile))
}

/// `name` opened or made relative to the folder (or file, for a stream) `root` by its handle
/// (`NtCreateFile` with `RootDirectory`): never a path, never a lookup from the drive again, and
/// never a name that is not one plain name (`one_name`; STATUS_OBJECT_NAME_INVALID otherwise).
pub(crate) fn nt_open(root: HANDLE, name: &[u16], access: u32, share: u32, disposition: u32, options: u32) -> Result<OwnedHandle, i32> {
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::NtCreateFile;
    use windows_sys::Win32::Foundation::{OBJ_CASE_INSENSITIVE, UNICODE_STRING};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    if name.is_empty() || name.len() > 300 || !one_name(name) {
        return Err(ST_NAME_INVALID);
    }
    let bytes = (name.len() * 2) as u16;
    let us = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: name.as_ptr() as *mut u16 };
    let oa = OBJECT_ATTRIBUTES { Length: size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: root, ObjectName: &us, Attributes: OBJ_CASE_INSENSITIVE, SecurityDescriptor: std::ptr::null(), SecurityQualityOfService: std::ptr::null() };
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut h: HANDLE = std::ptr::null_mut();
    // SAFETY: the name and attributes live across the call; the handle is owned below.
    let status = unsafe { NtCreateFile(&mut h, access, &oa, &mut io, std::ptr::null(), A_NORMAL, share, disposition, options, std::ptr::null(), 0) };
    if status < 0 {
        return Err(status);
    }
    // SAFETY: a handle just made, owned by nothing else.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as _) })
}

/// What a handle says of itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Info {
    pub attrs: u32,
    pub tag: u32,
    pub size: u64,
    /// FILETIME ticks.
    pub mtime: u64,
    pub ctime: i64,
    pub links: u32,
    pub id: Option<(u64, [u8; 16])>,
}

impl Info {
    fn is_link(&self) -> bool {
        self.attrs & A_REPARSE != 0 && self.tag & SURROGATE != 0
    }
    fn is_dir(&self) -> bool {
        self.attrs & A_DIRECTORY != 0
    }
    fn placeholder(&self) -> bool {
        self.attrs & comp::ONLINE_ONLY != 0
    }
    /// What a change of the file while it is read would move: size, last write, change time, id.
    fn stamp(&self) -> (u64, u64, i64, Option<(u64, [u8; 16])>) {
        (self.size, self.mtime, self.ctime, self.id)
    }
}

/// A file's or folder's identity by its handle, exactly as `copy::file_id` reads it by path
/// (FileIdInfo, else the older 64-bit index; zeros are unknown).
pub(crate) fn identity(h: HANDLE) -> Option<(u64, [u8; 16])> {
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, FILE_ID_INFO, FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx};
    // SAFETY: plain data, filled by the calls; an open handle.
    unsafe {
        let mut info: FILE_ID_INFO = std::mem::zeroed();
        let out = if GetFileInformationByHandleEx(h, FileIdInfo, (&mut info as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) != 0 && info.FileId.Identifier != [0u8; 16] {
            Some((info.VolumeSerialNumber, info.FileId.Identifier))
        } else {
            let mut b: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            if GetFileInformationByHandle(h, &mut b) != 0 {
                let mut id = [0u8; 16];
                id[..4].copy_from_slice(&b.nFileIndexLow.to_le_bytes());
                id[4..8].copy_from_slice(&b.nFileIndexHigh.to_le_bytes());
                Some((b.dwVolumeSerialNumber as u64, id))
            } else {
                None
            }
        };
        out.filter(|(serial, id)| *serial != 0 && *id != [0u8; 16])
    }
}

pub(crate) fn info(h: HANDLE) -> std::io::Result<Info> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_STANDARD_INFO, FileAttributeTagInfo, FileBasicInfo, FileStandardInfo, GetFileInformationByHandleEx};
    // SAFETY: plain data, filled by the calls; an open handle.
    unsafe {
        let mut t: FILE_ATTRIBUTE_TAG_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(h, FileAttributeTagInfo, (&mut t as *mut FILE_ATTRIBUTE_TAG_INFO).cast(), size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut b: FILE_BASIC_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(h, FileBasicInfo, (&mut b as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut s: FILE_STANDARD_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(h, FileStandardInfo, (&mut s as *mut FILE_STANDARD_INFO).cast(), size_of::<FILE_STANDARD_INFO>() as u32) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Info {
            attrs: t.FileAttributes,
            tag: if t.FileAttributes & A_REPARSE != 0 { t.ReparseTag } else { 0 },
            size: if t.FileAttributes & A_DIRECTORY != 0 { 0 } else { s.EndOfFile.max(0) as u64 },
            mtime: b.LastWriteTime.max(0) as u64,
            ctime: b.ChangeTime,
            links: s.NumberOfLinks,
            id: identity(h),
        })
    }
}

/// The open file renamed to `name` inside the folder `root`, by both handles
/// (`FileRenameInformation`): never replacing (`AlreadyExists`) unless `replace`.
fn rename_by(h: HANDLE, root: HANDLE, name: &[u16], replace: bool) -> std::io::Result<()> {
    set_rename(h, root, name, if replace { 1 } else { 0 }, 10)
}

/// The open file put in the place of `name` inside `root` in one step, POSIX semantics (the old
/// file may be held open by readers: its name goes, its readers keep reading it), read-only
/// ignored (`FileRenameInformationEx`). A file system without it answers ERROR_INVALID_PARAMETER.
fn replace_by(h: HANDLE, root: HANDLE, name: &[u16]) -> std::io::Result<()> {
    // FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE
    set_rename(h, root, name, 0x1 | 0x2 | 0x40, 65)
}

fn set_rename(h: HANDLE, root: HANDLE, name: &[u16], flags: u32, class: i32) -> std::io::Result<()> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_RENAME_INFORMATION, NtSetInformationFile};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let header = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let size = header + (name.len() + 1) * 2;
    let mut buf = vec![0u64; size.div_ceil(8)];
    let info = buf.as_mut_ptr() as *mut FILE_RENAME_INFORMATION;
    // SAFETY: an 8-byte aligned buffer large enough for the header and the name with its NUL.
    unsafe {
        (*info).Anonymous.Flags = flags;
        (*info).RootDirectory = root;
        (*info).FileNameLength = (name.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(name.as_ptr(), std::ptr::addr_of_mut!((*info).FileName) as *mut u16, name.len());
    }
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: the open file (with DELETE access), a status block and the buffer of the size given.
    let status = unsafe { NtSetInformationFile(h, &mut io, info as *const _, size as u32, class) };
    if status < 0 { Err(status_io(status)) } else { Ok(()) }
}

/// The open file (or empty folder) marked deleted on its own handle: gone when the handle closes.
/// `FileDispositionInfoEx` with POSIX semantics and read-only ignored where the file system has it
/// (a read-only file this run made, a move's read-only original: the window's `copy::remove_file`
/// clears the flag first), else the classic disposition.
fn delete_by(h: HANDLE) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_INFO, SetFileInformationByHandle};
    #[repr(C)]
    struct Ex {
        flags: u32,
    }
    // FILE_DISPOSITION_FLAG_DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE
    let ex = Ex { flags: 0x1 | 0x2 | 0x10 };
    // SAFETY: the open handle (DELETE access) and a struct of the size given (21: FileDispositionInfoEx).
    if unsafe { SetFileInformationByHandle(h, 21, (&ex as *const Ex).cast(), size_of::<Ex>() as u32) } != 0 {
        return Ok(());
    }
    let first = std::io::Error::last_os_error();
    if !matches!(first.raw_os_error(), Some(1 | 50 | 87 | 124)) {
        return Err(first);
    }
    let d = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: as above (4: FileDispositionInfo).
    if unsafe { SetFileInformationByHandle(h, 4, (&d as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A file's modified time and attributes set on its handle (creation and access times left as
/// they are: the window's engine gives a copy a new creation time and the original's modified time).
fn set_basic(h: HANDLE, mtime: u64, attrs: u32) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_BASIC_INFO, SetFileInformationByHandle};
    let b = FILE_BASIC_INFO { CreationTime: 0, LastAccessTime: 0, LastWriteTime: mtime as i64, ChangeTime: 0, FileAttributes: if attrs == 0 { A_NORMAL } else { attrs } };
    // SAFETY: the open handle (attribute writing) and the struct of the size given (0: FileBasicInfo).
    if unsafe { SetFileInformationByHandle(h, 0, (&b as *const FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A second handle on the same open file, with other access and flags (`ReOpenFile`): never a
/// lookup by name.
fn reopen(h: HANDLE, access: u32, share: u32, flags: u32) -> std::io::Result<std::fs::File> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::ReOpenFile;
    // SAFETY: an open handle; the new one is owned by the File below.
    let n = unsafe { ReOpenFile(h, access, share, flags) };
    if n == INVALID_HANDLE_VALUE || n.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a handle just made, owned by nothing else.
    Ok(unsafe { std::fs::File::from_raw_handle(n as _) })
}

/// The open file's named data streams (`:name:$DATA`, the main one left out), with their sizes.
fn streams(h: HANDLE) -> std::io::Result<Vec<Vec<u16>>> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_STREAM_INFO, FileStreamInfo, GetFileInformationByHandleEx};
    let mut buf = vec![0u64; 8 * 1024];
    loop {
        // SAFETY: an open handle and an 8-byte aligned buffer of the size given.
        if unsafe { GetFileInformationByHandleEx(h, FileStreamInfo, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32) } != 0 {
            break;
        }
        let e = std::io::Error::last_os_error();
        match e.raw_os_error() {
            // No streams at all (a folder, some file systems).
            Some(38) => return Ok(Vec::new()),
            Some(234 | 122) if buf.len() < 1 << 20 => buf = vec![0u64; buf.len() * 4],
            Some(1 | 50 | 87 | 124) => return Ok(Vec::new()),
            _ => return Err(e),
        }
    }
    let base = buf.as_ptr() as *const u8;
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        // SAFETY: Windows filled whole entries from `base`; each says where the next is.
        let e = unsafe { std::ptr::read_unaligned(base.add(at) as *const FILE_STREAM_INFO) };
        let name_at = std::mem::offset_of!(FILE_STREAM_INFO, StreamName);
        // SAFETY: the entry's name, StreamNameLength bytes after its header.
        let name = unsafe { std::slice::from_raw_parts(base.add(at + name_at) as *const u16, e.StreamNameLength as usize / 2) }.to_vec();
        let text = String::from_utf16_lossy(&name);
        if e.StreamNameLength > 0 && text != "::$DATA" && text.ends_with(":$DATA") {
            out.push(name);
        }
        if e.NextEntryOffset == 0 {
            break;
        }
        at += e.NextEntryOffset as usize;
    }
    Ok(out)
}

/// The size of an open file's extended attributes (`FileEaInformation`); None when it cannot be told.
fn ea_size(h: HANDLE) -> Option<u32> {
    use windows_sys::Wdk::Storage::FileSystem::NtQueryInformationFile;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let mut size = 0u32;
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: an open handle, a status block, a u32 of the size given (7: FileEaInformation).
    let st = unsafe { NtQueryInformationFile(h, &mut io, (&mut size as *mut u32).cast(), 4, 7) };
    (st >= 0).then_some(size)
}

/// The most extended-attribute bytes carried over (NTFS keeps at most 64 KiB per file).
const EA_CAP: usize = 256 << 10;

/// The source's extended attributes written to the copy, through the two open handles
/// (`NtQueryEaFile`, `NtSetEaFile`), then checked present on the copy (the same size). True when
/// there were none, or they are on the copy now.
fn copy_eas(src: HANDLE, dst: HANDLE) -> bool {
    use windows_sys::Wdk::Storage::FileSystem::{NtQueryEaFile, NtSetEaFile};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let Some(want) = ea_size(src) else { return false };
    if want == 0 {
        return true;
    }
    let mut buf = vec![0u64; ((want as usize).max(4096) * 2).min(EA_CAP) / 8];
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: an open handle (read-EA access), a status block and a buffer of the size given; the
    // whole list from the start, no list of names asked.
    let st = unsafe { NtQueryEaFile(src, &mut io, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, false, std::ptr::null(), 0, std::ptr::null(), true) };
    if st < 0 {
        return false;
    }
    let used = (io.Information as usize).min(buf.len() * 8);
    if used == 0 {
        return false;
    }
    // SAFETY: plain data, filled by the call.
    let mut io2: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: an open handle (write-EA access), a status block, the list Windows just gave.
    let st = unsafe { NtSetEaFile(dst, &mut io2, buf.as_ptr().cast(), used as u32) };
    st >= 0 && ea_size(dst) == Some(want)
}

/// Sixteen random hex digits from Windows' own generator: a temporary name nobody can foresee.
fn random_hex() -> String {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
    let mut b = [0u8; 8];
    // SAFETY: a buffer of the length given; the system's generator, no algorithm handle.
    let st = unsafe { BCryptGenRandom(std::ptr::null_mut(), b.as_mut_ptr(), b.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if st < 0 {
        // Never seen; a name that is still unique (the run id is in it) if not unforeseeable.
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
        b = t.to_le_bytes();
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Why a name from outside (the source listing, a "Keep both" name) is not one VibeCopy's command
/// line makes at the destination: empty, `.`/`..`, a separator, a colon (a stream), a wildcard or
/// a control character, a trailing dot or space, over 255 characters, or a reserved device name
/// (CON, PRN, AUX, NUL, COM0-9, LPT0-9, with or without an extension). Never fixed up.
pub fn bad_name(name: &OsStr) -> bool {
    let u: Vec<u16> = name.encode_wide().collect();
    let bad = |c: u16| c < 32 || "\\/:*?\"<>|".encode_utf16().any(|b| b == c);
    if u.is_empty() || u.len() > 255 || u == [46] || u == [46, 46] || u.iter().any(|&c| bad(c)) || matches!(u.last(), Some(&46 | &32)) {
        return true;
    }
    let text = String::from_utf16_lossy(&u);
    let stem = text.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem[3..].chars().all(|c| c.is_ascii_digit() || matches!(c, '¹' | '²' | '³')))
        || ((stem.starts_with("COM") || stem.starts_with("LPT")) && stem.chars().count() == 4 && matches!(stem.chars().last(), Some('¹' | '²' | '³')))
}

fn units(s: &OsStr) -> Vec<u16> {
    s.encode_wide().collect()
}

/// The digest a plan binds besides its rows (COPYW-N-4): SHA-256 over its id, time, mode, rule,
/// verify, destination (path, identity, drive), sources (paths, identities) and excludes, as one
/// canonical JSON text (keys sorted). Stored in the plan file, recorded in apply's mark and the run's
/// head; every later step compares all three.
pub(crate) fn plan_digest(p: &PlanFile) -> String {
    let repr = |x: &Path| serde_json::to_value(crate::paths::serde_path::to_repr(x.as_os_str())).unwrap_or(serde_json::Value::Null);
    let v = serde_json::json!({
        "app": p.app, "format": p.format, "id": p.id, "made": p.made, "mode": p.mode, "if_exists": p.if_exists, "verify": p.verify,
        "dest": repr(&p.dest), "dest_id": p.dest_id, "dest_volume": p.dest_volume,
        "sources": p.sources.iter().map(|s| repr(s)).collect::<Vec<_>>(), "source_ids": p.source_ids, "excludes": p.excludes,
    });
    let text = serde_json::to_vec(&v).unwrap_or_default();
    crate::verify::sha256(&text).map(|d| crate::verify::hex(&d)).unwrap_or_default()
}

/// `<volume serial, 16 hex>:<file id, 32 hex>` read back.
pub(crate) fn parse_id(s: &str) -> Option<(u64, [u8; 16])> {
    let (a, b) = s.split_once(':')?;
    if a.len() != 16 || b.len() != 32 {
        return None;
    }
    let serial = u64::from_str_radix(a, 16).ok()?;
    let mut id = [0u8; 16];
    for (k, x) in id.iter_mut().enumerate() {
        *x = u8::from_str_radix(&b[k * 2..k * 2 + 2], 16).ok()?;
    }
    Some((serial, id))
}

// ---------- the destination and the sources, reached again ----------

/// How the person's folders are walked again: a junction onto a local disk judged by its target
/// (a folder moved to another drive keeps working), a cloud placeholder folder passed (a OneDrive
/// folder as the destination); a symbolic link refused, and only this PC's own disks.
const PERSON: guard::WalkRules = guard::WalkRules { junctions: true, placeholder_folders: true };

/// A folder held for one folder's work: the guard's walk (the root itself) or a folder below it
/// opened by handle.
enum FolderH {
    Root(guard::Walked),
    Below(OwnedHandle),
}

impl FolderH {
    fn raw(&self) -> HANDLE {
        match self {
            FolderH::Root(w) => w.folder().map_or(std::ptr::null_mut(), |h| h.as_raw_handle() as HANDLE),
            FolderH::Below(h) => raw(h),
        }
    }
}

/// Why a folder of the run was not reached.
#[derive(Debug)]
enum Open {
    /// A link of any kind on the way below the root, or at the folder: never followed.
    Link,
    /// Not there (a folder of the plan that went).
    Missing,
    /// A file where a folder is.
    NotFolder,
    /// The root itself is no longer the plan's folder (identity), or cannot be walked to.
    Root(&'static str),
    Io(std::io::Error),
}

/// One folder opened as itself relative to `parent`.
fn open_child_dir(parent: HANDLE, name: &OsStr) -> Result<OwnedHandle, Open> {
    let n = units(name);
    let h = nt_open(parent, &n, LIST | TRAVERSE | READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS).map_err(|s| match s {
        ST_NAME_NOT_FOUND | ST_PATH_NOT_FOUND => Open::Missing,
        ST_NOT_A_DIRECTORY => Open::NotFolder,
        s => Open::Io(status_io(s)),
    })?;
    let i = info(raw(&h)).map_err(Open::Io)?;
    // A name surrogate (symbolic link, junction, mount point) is never gone through; other reparse
    // points (a cloud folder, dedup) are folders as the window takes them.
    if i.is_link() {
        return Err(Open::Link);
    }
    if !i.is_dir() {
        return Err(Open::NotFolder);
    }
    Ok(h)
}

/// A root (the destination, or a source folder) judged and walked again, its identity the plan's.
pub(crate) struct Root {
    pub checked: Checked,
    pub id: Option<(u64, [u8; 16])>,
    pub what: What,
}

impl Root {
    /// The root walked again from its drive down (the guard's walk), its identity compared with
    /// the plan's, then `rel` below it opened name by name, each as itself: one folder held at the
    /// end, nothing above it.
    fn open(&self, rel: &Path) -> Result<FolderH, Open> {
        let w = guard::walk(&self.checked, PERSON).map_err(|r| Open::Root(if matches!(r, guard::WalkRefusal::Missing { .. }) { "gone" } else { r.word() }))?;
        let Some(held) = w.folder() else { return Err(Open::Root("not_a_folder")) };
        let rh = held.as_raw_handle() as HANDLE;
        // A folder root is the plan's folder; a file root's folder is the folder the file is in
        // (the file itself is judged by its row).
        if self.what == What::Folder && (self.id.is_none() || identity(rh) != self.id) {
            return Err(Open::Root("changed"));
        }
        let mut cur: Option<OwnedHandle> = None;
        for c in rel.components() {
            let Component::Normal(name) = c else { return Err(Open::Missing) };
            let parent = cur.as_ref().map_or(rh, raw);
            cur = Some(open_child_dir(parent, name)?);
        }
        Ok(match cur {
            Some(h) => FolderH::Below(h),
            None => FolderH::Root(w),
        })
    }

    /// A file root's own name as the volume stores it (the walk's last name).
    fn file_name(&self) -> Option<OsString> {
        guard::walk(&self.checked, PERSON).ok().and_then(|w| w.names().last().cloned())
    }
}

/// The plan's destination and sources, proved again.
pub(crate) struct Proven {
    pub dest: Root,
    pub sources: Vec<Root>,
}

/// A refusal of the destination or a source met again at apply.
fn walk_refusal(label: &str, given: &Path, r: guard::WalkRefusal) -> Failure {
    use guard::WalkRefusal as W;
    match r {
        W::Network | W::Device => Failure::refused(format!("The {label} is on a network share or a drive that is not this PC's own; the command line copies only between this PC's own disks (by handle, never through a link), so nothing was done. VibeCopy's window copies there."), "needs_window").with_path(given),
        W::Missing { .. } => Failure::new("changed", format!("The {label} is no longer there, so nothing was done.")).with_state("gone").with_path(given),
        W::Link => Failure::refused(format!("The {label} is reached through a link that the command line does not follow, so nothing was done."), "link").with_path(given),
        other => Failure::refused(format!("The {label} could not be walked to as itself, so nothing was done."), other.word()).with_path(given),
    }
}

/// The destination and every source of the plan judged by the plan's own judge, walked by the
/// guard, and compared with the plan by identity; the refused combinations judged again on the
/// folders; for a move, a source inside VibeCopy's own or a system folder refused.
pub(crate) fn prove(svc: &Services, plan: &PlanFile) -> Result<Proven, Failure> {
    let places = SessionPlaces(svc);
    let judge = Judge { places: &places, cwd: &svc.cwd, look: &svc.look, probe: &*svc.probe };
    let dest_given = plan.dest.as_path();
    let dest = match judge.judge(dest_given) {
        Ok((c, What::Folder)) => c,
        Ok((_, What::File)) => return Err(Failure::new("changed", "The destination is a file now, so nothing was done.").with_state("dest_changed").with_path(dest_given)),
        Err(Refused::Missing) => return Err(Failure::new("changed", "The destination folder is no longer there, and the command line never makes it, so nothing was done.").with_state("gone").with_path(dest_given)),
        Err(Refused::Path(Refusal::UnknownServer)) => return Err(Failure::refused("The destination is on a network server; the command line copies only between this PC's own disks, so nothing was done. VibeCopy's window copies there.", "needs_window").with_path(dest_given)),
        Err(r) => return Err(comp::refused("destination", dest_given, r)),
    };
    let own = vec![svc.paths.config.clone(), svc.paths.local_data.clone()];
    match Protected::new(own.clone(), true).refuses(&dest) {
        None => {}
        Some(Refusal::SystemFolder) => return Err(Failure::refused("The destination is inside Windows, Program Files or a Startup folder, so nothing was done.", "system_folder").with_path(dest_given)),
        Some(r) => return Err(core::path_refusal(&comp::APP, "destination", dest_given, r)),
    }
    let walked = guard::walk(&dest, PERSON).map_err(|r| walk_refusal("destination", dest_given, r))?;
    let held = walked.folder().ok_or_else(|| Failure::new("changed", "The destination is not a folder now, so nothing was done.").with_state("dest_changed").with_path(dest_given))?;
    let dest_id = plan.dest_id.as_deref().and_then(parse_id);
    let now_id = identity(held.as_raw_handle() as HANDLE);
    if dest_id.is_none() || now_id != dest_id {
        return Err(Failure::new("changed", "The destination folder is not the folder the plan was made for (another folder now has its name, or it was moved), so nothing was done.").with_state("dest_changed").with_path(dest_given));
    }
    if plan.dest_volume.is_some() && now_id.map(|i| i.0) != plan.dest_volume {
        return Err(Failure::new("changed", "The destination's drive is not the one the plan was made for, so nothing was done.").with_state("dest_changed").with_path(dest_given));
    }
    drop(walked);
    let mut sources = Vec::new();
    for (k, s) in plan.sources.iter().enumerate() {
        let (c, what) = match judge.judge(s) {
            Ok(x) => x,
            Err(Refused::Missing) => return Err(Failure::new("changed", "A source is no longer there, so nothing was done.").with_state("source_changed").with_path(s)),
            Err(Refused::Path(Refusal::UnknownServer)) => return Err(Failure::refused("A source is on a network server; the command line copies only between this PC's own disks, so nothing was done. VibeCopy's window copies from there.", "needs_window").with_path(s)),
            Err(r) => return Err(comp::source_refused(s, r)),
        };
        let w = guard::walk(&c, PERSON).map_err(|r| walk_refusal("source", s, r))?;
        let now = match what {
            What::Folder => w.folder().map(|h| identity(h.as_raw_handle() as HANDLE)).unwrap_or(None),
            What::File => {
                let parent = w.folder().map_or(std::ptr::null_mut(), |h| h.as_raw_handle() as HANDLE);
                let name = w.names().last().cloned().unwrap_or_default();
                nt_open(parent, &units(&name), READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS).ok().and_then(|h| identity(raw(&h)))
            }
        };
        let want = plan.source_ids.get(k).cloned().flatten().as_deref().and_then(parse_id);
        if want.is_none() || now != want {
            return Err(Failure::new("changed", "A source is not the file or folder the plan was made from (another one has its name now, or it was moved), so nothing was done.").with_state("source_changed").with_path(s));
        }
        drop(w);
        if what == What::Folder {
            match guard::inside(&dest, &[c.as_path().to_path_buf()]) {
                Ok(true) => return Err(Failure::refused("The destination is inside a source, or is the same folder as one, so the copy would copy itself.", "inside_source").with_path(s)),
                Ok(false) => {}
                Err(r) => return Err(comp::source_refused(s, Refused::Path(r))),
            }
        }
        if let Some(parent) = c.parent()
            && guard::same_output(&parent, &dest)
        {
            return Err(Failure::refused("A source is already in the destination folder, so its copy would land on itself.", "same_folder").with_path(s));
        }
        if plan.mode == "move" {
            let folder = if what == What::Folder { Some(c.clone()) } else { c.parent() };
            if let Some(f) = folder
                && let Some(r) = Protected::new(own.clone(), true).refuses(&f)
            {
                let state = if r == Refusal::SystemFolder { "system_folder" } else { "own_folder" };
                return Err(Failure::refused("A source of this move is inside VibeCopy's own folders or a system folder, whose files the command line never deletes, so nothing was done.", state).with_path(s));
            }
        }
        sources.push(Root { checked: c, id: want, what });
    }
    Ok(Proven { dest: Root { checked: dest, id: dest_id, what: What::Folder }, sources })
}

// ---------- the plan's rows, laid out ----------

/// What a row of the plan asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    Copy,
    Replace,
    KeepBoth,
    Make,
    Merge,
    /// skip rows (links, files already there, own folders): nothing to do.
    Skip,
    /// unreadable rows of files (bad names, unreadable at plan time): never done.
    Unreadable,
    /// Rows a plan that can be applied never has (ask, blocked, unknown, not checked, a folder not
    /// walked): ppliable refuses such a plan before anything is done.
    Never,
}

/// Where a row's source is: the source root itself, or a name in a folder below a folder root.
#[derive(Clone, Debug)]
enum SrcAt {
    Root,
    In { dir: PathBuf, name: OsString },
}

/// A row laid out: what it asks, its folder row, where it lands and where it comes from.
#[derive(Clone, Debug)]
pub(crate) struct Laid {
    pub ask: Ask,
    pub dir: bool,
    pub parent: Option<usize>,
    /// The folder it lands in, below the destination.
    pub tdir: PathBuf,
    /// The name it gets there.
    pub tname: OsString,
    src: SrcAt,
    pub source: usize,
}

/// The plan's rows laid out (folders before what is in them, the walk's order); a row whose path
/// is not a plain relative path, or whose source index is out of range, is a damaged plan.
pub(crate) fn lay_out(plan: &PlanFile) -> Result<Vec<Laid>, &'static str> {
    let mut out: Vec<Laid> = Vec::with_capacity(plan.rows.len());
    let mut stack: Vec<usize> = Vec::new();
    for r in &plan.rows {
        if r.source >= plan.sources.len() || !crate::paths::plain_rel(&r.rel) {
            return Err("a row names no source of the plan, or a place outside the destination");
        }
        let depth = r.rel.components().count();
        while let Some(&top) = stack.last() {
            let tr = &plan.rows[top];
            if r.rel.starts_with(&tr.rel) && tr.rel.components().count() < depth && tr.source == r.source {
                break;
            }
            stack.pop();
        }
        let parent = stack.last().copied();
        if depth > 1 && parent.is_none() {
            return Err("a row's folder is not in the plan");
        }
        if let Some(p) = parent
            && plan.rows[p].rel.components().count() + 1 != depth
        {
            return Err("a row's folder is not in the plan");
        }
        let ask = match r.action.as_str() {
            "copy" => Ask::Copy,
            "replace" => Ask::Replace,
            "keep_both" if r.dir => Ask::Make,
            "keep_both" => Ask::KeepBoth,
            "make" => Ask::Make,
            "merge" => Ask::Merge,
            "skip" => Ask::Skip,
            "unreadable" if !r.dir => Ask::Unreadable,
            "ask" | "blocked" | "unknown" | "not_checked" | "unreadable" => Ask::Never,
            _ => return Err("a row asks something that cannot be applied"),
        };
        let own = r.rel.file_name().map(OsStr::to_os_string).unwrap_or_default();
        let tname = match (&r.to, ask) {
            (Some(to), Ask::KeepBoth | Ask::Make) if r.action == "keep_both" => {
                let n = to.as_os_str().to_os_string();
                if !crate::paths::plain_name(&n) {
                    return Err("a \"Keep both\" name is not one plain name");
                }
                n
            }
            _ => own.clone(),
        };
        let tdir = match parent {
            Some(p) => out[p].tdir.join(&out[p].tname),
            None => PathBuf::new(),
        };
        let src = if depth == 1 {
            SrcAt::Root
        } else {
            let below: PathBuf = r.rel.components().skip(1).collect();
            SrcAt::In { dir: below.parent().map(Path::to_path_buf).unwrap_or_default(), name: own }
        };
        out.push(Laid { ask, dir: r.dir, parent, tdir, tname, src, source: r.source });
        if r.dir {
            stack.push(out.len() - 1);
        }
    }
    Ok(out)
}

// ---------- the run record ----------

/// The process working on a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Owner {
    pub pid: u32,
    /// ms since 1970.
    pub started: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub rows: u64,
    pub done: u64,
    pub copied: u64,
    pub replaced: u64,
    pub made: u64,
    pub merged: u64,
    pub moved: u64,
    pub source_kept: u64,
    pub skipped: u64,
    pub not_done: u64,
    pub changed: u64,
    pub left: u64,
    pub bytes: u64,
}

/// A run's head: `copies\<run>.json`, rewritten whole at each state change and now and then.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Head {
    pub app: String,
    pub format: u32,
    pub id: String,
    pub plan: String,
    /// ms since 1970.
    pub made: i64,
    pub mode: String,
    pub verify: bool,
    pub if_exists: String,
    #[serde(with = "crate::paths::serde_path")]
    pub dest: PathBuf,
    pub dest_id: Option<String>,
    /// running, paused, partial, done, discarded, undone, partly_undone.
    pub state: String,
    pub owner: Option<Owner>,
    pub attempts: u32,
    /// ms since 1970.
    pub updated: i64,
    pub counts: Counts,
    #[serde(default)]
    pub to_write: u64,
    /// The plan's digest (`plan_digest`), as the plan file and the mark hold it.
    #[serde(default)]
    pub digest: String,
}

/// A run's state words.
pub const RUN_STATES: &[&str] = &["running", "paused", "partial", "done", "discarded", "undone", "partly_undone", "interrupted"];

/// One line of a run's journal.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "k")]
pub(crate) enum Ev {
    /// A temporary file is about to be made under this name (before it is made).
    #[serde(rename = "t")]
    Temp { row: u32, name: String },
    /// It was made, with this identity.
    #[serde(rename = "c")]
    Made { row: u32, name: String, id: String },
    /// It was removed (or found gone).
    #[serde(rename = "x")]
    Gone { row: u32, name: String },
    /// The copy is in place under its final name, with this identity, size and time; `replaced`:
    /// it took the place of a file that was there (never undone).
    /// `src`: the original as it was read for this copy (identity, size, modified and change
    /// time; none on a line recovered after a kill): a move deletes the original only when it is
    /// still exactly that (COPYW-N-3).
    #[serde(rename = "p")]
    Placed {
        row: u32,
        id: String,
        size: u64,
        mtime: u64,
        replaced: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        src: Option<SrcStamp>,
    },
    /// A folder is about to be made.
    #[serde(rename = "m")]
    Mkdir { row: u32 },
    /// It was made (or adopted: an empty plain folder found at its name after a kill between the
    /// two lines), with this identity.
    #[serde(rename = "d")]
    Dir { row: u32, id: String, adopted: bool },
    /// A move's original was deleted.
    #[serde(rename = "s")]
    SourceGone { row: u32 },
    /// A move's emptied source folder was removed.
    #[serde(rename = "f")]
    SourceFolderGone { row: u32 },
    /// The row's outcome in this attempt.
    #[serde(rename = "r")]
    Result { row: u32, result: String, reason: Option<String> },
    /// What undo did to a file or folder this run made.
    #[serde(rename = "u")]
    Undone { row: u32, result: String },
}

/// A move's original as its copy read it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SrcStamp {
    pub id: String,
    pub size: u64,
    pub mtime: u64,
    pub ctime: i64,
}

/// A placed copy as the journal tells it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlacedRec {
    pub id: String,
    pub size: u64,
    pub mtime: u64,
    pub replaced: bool,
    pub src: Option<SrcStamp>,
}

/// A row's state, rebuilt from the journal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RowState {
    pub result: Option<String>,
    pub reason: Option<String>,
    pub placed: Option<PlacedRec>,
    /// Every temporary file's identity this run recorded for the row ("made" lines): undo takes
    /// back a placed copy only when its identity is one of these (COPYW-N-2).
    pub made_ids: Vec<String>,
    pub dir: Option<String>,
    pub mkdir: bool,
    pub source_gone: bool,
    pub source_folder_gone: bool,
    /// A temporary file the journal names and nothing says is gone: its name and identity.
    pub temp: Option<(String, Option<String>)>,
    pub undone: Option<String>,
}

impl Ev {
    fn row(&self) -> usize {
        match self {
            Ev::Temp { row, .. } | Ev::Made { row, .. } | Ev::Gone { row, .. } | Ev::Placed { row, .. } | Ev::Mkdir { row } | Ev::Dir { row, .. } | Ev::SourceGone { row } | Ev::SourceFolderGone { row } | Ev::Result { row, .. } | Ev::Undone { row, .. } => *row as usize,
        }
    }

    /// What the line says of its row.
    fn apply(&self, st: &mut RowState) {
        match self {
            Ev::Temp { name, .. } => st.temp = Some((name.clone(), None)),
            Ev::Made { name, id, .. } => {
                st.temp = Some((name.clone(), Some(id.clone())));
                st.made_ids.push(id.clone());
            }
            Ev::Gone { name, .. } => {
                if st.temp.as_ref().is_some_and(|t| &t.0 == name) {
                    st.temp = None;
                }
            }
            Ev::Placed { id, size, mtime, replaced, src, .. } => {
                st.placed = Some(PlacedRec { id: id.clone(), size: *size, mtime: *mtime, replaced: *replaced, src: src.clone() });
                st.temp = None;
            }
            Ev::Mkdir { .. } => st.mkdir = true,
            Ev::Dir { id, .. } => st.dir = Some(id.clone()),
            Ev::SourceGone { .. } => st.source_gone = true,
            Ev::SourceFolderGone { .. } => st.source_folder_gone = true,
            Ev::Result { result, reason, .. } => {
                st.result = Some(result.clone());
                st.reason = reason.clone();
            }
            Ev::Undone { result, .. } => st.undone = Some(result.clone()),
        }
    }
}

/// The rows' states from the journal's lines, in order (a line naming no row of the plan is left
/// out).
pub(crate) fn rebuild(rows: usize, evs: &[Ev]) -> Vec<RowState> {
    let mut s = vec![RowState::default(); rows];
    for e in evs {
        if let Some(st) = s.get_mut(e.row()) {
            e.apply(st);
        }
    }
    s
}

/// The run's copies folder, held as itself (made when `make`).
fn copies(svc: &Services, make: bool) -> Result<OwnFolder, Failure> {
    guard::own_folder(&svc.paths.local_data, &[COPIES], make).map_err(|r| own_refusal("copies", &svc.paths.local_data.join(COPIES), r))
}

/// The plans folder, held as itself.
fn plans(svc: &Services) -> Result<OwnFolder, Failure> {
    guard::own_folder(&svc.paths.local_data, &["plans"], false).map_err(|r| own_refusal("plans", &svc.paths.local_data.join("plans"), r))
}

fn own_refusal(what: &str, path: &Path, r: guard::WalkRefusal) -> Failure {
    match r {
        guard::WalkRefusal::Missing { .. } => Failure::new("not_found", format!("VibeCopy's {what} folder is not there.")).with_path(path),
        guard::WalkRefusal::Link => Failure::refused(format!("VibeCopy's {what} folder, or a folder on the way to it, is a link, so nothing was done."), "own_folder_link").with_path(path),
        guard::WalkRefusal::Os(c) => Failure::new("io", format!("VibeCopy's {what} folder could not be used.")).with_path(path).with_detail(core::os_words(&std::io::Error::from_raw_os_error(c as i32))),
        other => Failure::refused(format!("VibeCopy's {what} folder is not a plain folder of its own on this PC, so nothing was done."), other.word()).with_path(path),
    }
}

fn at_words(e: &guard::AtError) -> String {
    match e {
        guard::AtError::Io(e) => core::os_words(e),
        other => other.word().to_string(),
    }
}

/// A run id: the run module's form (`YYYYMMDD-HHMMSS-xxxx`).
pub fn is_run_id(s: &str) -> bool {
    crate::cli_runs::is_id(s)
}

fn read_head(c: &OwnFolder, id: &str) -> Result<Head, Failure> {
    let bytes = c.read_capped(&format!("{id}.json"), HEAD_CAP).map_err(|e| match e {
        guard::ReadRefusal::Missing => Failure::new("not_found", "There is no such copy run (history lists them).").with_value(OsStr::new(id)),
        guard::ReadRefusal::Io(e) => Failure::new("io", "The run's record could not be read.").with_detail(core::os_words(&e)),
        other => Failure::refused("The run's record is not a regular file VibeCopy made, so it was not read.", other.word()),
    })?;
    let h: Head = serde_json::from_slice(&bytes).map_err(|e| Failure::new("io", "The run's record is damaged.").with_state("damaged").with_detail(e.to_string()))?;
    if h.app != comp::APP_NAME || h.format != HEAD_FORMAT || h.id != id || !comp::is_plan_id(&h.plan) || !RUN_STATES.contains(&h.state.as_str()) {
        return Err(Failure::new("io", "The run's record is damaged.").with_state("damaged"));
    }
    Ok(h)
}

fn write_head(c: &OwnFolder, h: &Head) -> Result<(), Failure> {
    let body = serde_json::to_vec(h).map_err(|e| Failure::new("internal", comp::INTERNAL).with_detail(e.to_string()))?;
    c.write(&format!("{}.json", h.id), &body, true).map_err(|e| Failure::new("io", "The run's record could not be written.").with_detail(at_words(&e)))
}

/// The run's journal files (`<run>.log<N>`), by attempt.
fn journal_names(c: &OwnFolder, id: &str) -> Result<Vec<(u32, OsString)>, Failure> {
    let l = c.list(100_000).map_err(|e| Failure::new("io", "VibeCopy's copies folder could not be listed.").with_detail(at_words(&e)))?;
    let prefix = format!("{id}.log");
    let mut v: Vec<(u32, OsString)> = l
        .entries
        .into_iter()
        .filter(|e| e.is_plain_file())
        .filter_map(|e| {
            let n = e.name.to_str()?.to_string();
            let k: u32 = n.strip_prefix(&prefix)?.parse().ok()?;
            (1..=100_000).contains(&k).then_some((k, e.name))
        })
        .collect();
    v.sort();
    Ok(v)
}

/// Whether `name` is exactly a temporary file of run `run`: `.vibecopy-<run>-<16 lowercase
/// hex>.part`, one plain name. Only such a name is ever opened from the journal (COPYW-N-1).
pub(crate) fn temp_ok(run: &str, name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".vibecopy-").and_then(|r| r.strip_prefix(run)).and_then(|r| r.strip_prefix('-')).and_then(|r| r.strip_suffix(".part")) else { return false };
    is_run_id(run) && rest.len() == 16 && rest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A journal line as this run could have written it: temporary names of this run only
/// (`temp_ok`), identities in their own form. Anything else is refused (counted, never acted on).
fn line_ok(run: &str, e: &Ev) -> bool {
    match e {
        Ev::Temp { name, .. } | Ev::Gone { name, .. } => temp_ok(run, name),
        Ev::Made { name, id, .. } => temp_ok(run, name) && parse_id(id).is_some(),
        Ev::Placed { id, src, .. } => parse_id(id).is_some() && src.as_ref().is_none_or(|s| parse_id(&s.id).is_some()),
        Ev::Dir { id, .. } => parse_id(id).is_some(),
        _ => true,
    }
}

/// Every line of the run's journals, attempt by attempt, and how many lines were refused
/// (`line_ok`: a name that is not this run's temporary name, an identity not in its form); a torn
/// last line (a kill mid-write) is left out; more than JOURNAL_CAP bytes in all is `damaged`.
pub(crate) fn read_journal(c: &OwnFolder, id: &str) -> Result<(Vec<Ev>, u64), Failure> {
    let mut out = Vec::new();
    let mut refused = 0u64;
    let mut total = 0u64;
    for (_, name) in journal_names(c, id)? {
        let left = JOURNAL_CAP.saturating_sub(total);
        let bytes = guard::read_capped_at(c.held(), &name, left).map_err(|e| match e {
            guard::ReadRefusal::Io(e) => Failure::new("io", "The run's journal could not be read.").with_detail(core::os_words(&e)),
            guard::ReadRefusal::TooBig => Failure::new("io", "The run's journal is larger than VibeCopy reads.").with_state("damaged"),
            other => Failure::refused("The run's journal is not a regular file VibeCopy made.", other.word()),
        })?;
        total += bytes.len() as u64;
        for line in bytes.split(|&b| b == b'\n') {
            if line.is_empty() {
                continue;
            }
            match serde_json::from_slice::<Ev>(line) {
                Ok(e) if line_ok(id, &e) => out.push(e),
                Ok(_) => refused += 1,
                Err(_) => {}
            }
        }
    }
    Ok((out, refused))
}

/// One attempt's journal: made new in the copies folder by its handle, appended line by line.
struct Log {
    file: std::fs::File,
}

impl Log {
    fn create(c: &OwnFolder, id: &str, attempt: u32) -> Result<Log, Failure> {
        let name = format!("{id}.log{attempt}");
        let file = guard::create_shared_at(c.held(), OsStr::new(&name), guard::Share { read: true, ..guard::Share::default() }).map_err(|e| Failure::new("io", "The run's journal could not be made, so nothing was changed.").with_detail(at_words(&e)))?;
        Ok(Log { file })
    }

    /// One line, written whole before the call returns (a killed process loses nothing written);
    /// a line that comes BEFORE the change it records (a temporary file about to be made, a folder
    /// about to be made) is also flushed to the drive first (COPYW-N-10).
    fn put(&mut self, e: &Ev) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(e).map_err(std::io::Error::other)?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        if matches!(e, Ev::Temp { .. } | Ev::Mkdir { .. }) {
            self.file.sync_data()?;
        }
        Ok(())
    }
}

// ---------- locks ----------

/// The locks a run holds while it works: its own, and one per destination folder it writes into.
pub(crate) struct Locks {
    _run: guard::Lock,
    _dest: Vec<guard::Lock>,
}

fn lock_key(id: (u64, [u8; 16])) -> String {
    comp::id_text(id).replace(':', "")
}

/// Whether the run's lock is held by a process now (a read open of a lock file held with no
/// sharing is a sharing violation; nothing is taken or made).
pub(crate) fn live(c: &OwnFolder, id: &str) -> bool {
    matches!(guard::open_at(c.held(), OsStr::new(&format!("{id}.lock"))), Err(guard::ReadRefusal::Io(e)) if e.raw_os_error() == Some(32))
}

fn take_run_lock(c: &OwnFolder, id: &str) -> Result<guard::Lock, Failure> {
    c.lock(&format!("{id}.lock")).map_err(|e| match e {
        guard::AtError::Busy => Failure::new("busy", "Another VibeCopy command is working on this run right now, so nothing was done.").with_state("running"),
        other => Failure::new("io", "The run's lock could not be taken, so nothing was done.").with_detail(at_words(&other)),
    })
}

fn take_dest_locks(c: &OwnFolder, ids: &[(u64, [u8; 16])]) -> Result<Vec<guard::Lock>, Failure> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for id in ids {
        if !seen.insert(*id) {
            continue;
        }
        match c.lock(&format!("dest-{}.lock", lock_key(*id))) {
            Ok(l) => out.push(l),
            Err(guard::AtError::Busy) => return Err(Failure::new("busy", "Another VibeCopy copy is writing into this destination (or a folder of it) right now, so nothing was done.").with_state("dest_busy")),
            Err(e) => return Err(Failure::new("io", "The destination's lock could not be taken, so nothing was done.").with_detail(at_words(&e))),
        }
    }
    Ok(out)
}

// ---------- dev hooks: a pause to kill at ----------

/// Live checks only (dev-hooks builds): VIBECOPY_DEV_PAUSE names points (comma-separated) where
/// the process says so on stderr and waits two minutes, the first time it gets there, so a test
/// can kill it exactly there. Compiled out of every shipped build (tests/pe.rs).
#[cfg(feature = "dev-hooks")]
fn dev_pause(point: &str) {
    use std::sync::Mutex;
    static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let Ok(v) = std::env::var("VIBECOPY_DEV_PAUSE") else { return };
    if !v.split(',').any(|p| p == point) {
        return;
    }
    {
        let mut s = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        if s.iter().any(|x| x == point) {
            return;
        }
        s.push(point.to_string());
    }
    eprintln!("VIBECOPY_DEV_PAUSE {point}");
    let ms = std::env::var("VIBECOPY_DEV_PAUSE_MS").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(120_000);
    std::thread::sleep(Duration::from_millis(ms.min(600_000)));
}

#[cfg(not(feature = "dev-hooks"))]
fn dev_pause(_point: &str) {}

// ---------- the work ----------

/// Why a run stops before its rows are done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Halt {
    /// `--max` (or a background run's day) is up.
    Time,
    /// A background run was asked to stop.
    Stop,
}

/// A run's progress, for a background run's file.
#[derive(Clone, Debug, Default)]
pub struct Progress {
    pub rows_done: u64,
    pub rows_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
    /// The row being worked on: its path below the destination as the plan has it (outside text:
    /// a value only, capped at CURRENT_CAP characters, control characters left out).
    pub current: Option<String>,
}

/// What a run is told from outside: when to stop, and where to say how far it is.
pub struct Hooks<'a> {
    pub halt: &'a dyn Fn() -> Option<Halt>,
    pub progress: &'a mut dyn FnMut(&Progress),
}

/// A row's outcome in this attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Out {
    Done(&'static str),
    /// Done, with a note the row keeps (`ea_not_copied`; a move's original kept: `source_kept`
    /// with its reason).
    DoneNote(&'static str, &'static str),
    NotDone(&'static str, Option<String>),
    Halted,
}

/// A whole-run failure met while working (the destination or a source root is no longer the
/// plan's): the run stops there, its rows left as they are.
struct Fatal(Failure);

struct Work<'a, 'h> {
    plan: &'a PlanFile,
    laid: Vec<Laid>,
    st: Vec<RowState>,
    proven: &'a Proven,
    run: String,
    verify: bool,
    log: Log,
    hooks: Hooks<'h>,
    /// The current destination folder (its path below the destination) and source folder.
    dfold: Option<(PathBuf, FolderH)>,
    sfold: Option<((usize, PathBuf), FolderH)>,
    halted: Option<Halt>,
    /// Temporary files removed before the rows (a kill's leftovers), left (not provably the run's,
    /// or a journal line refused), and found in the folders without a journal line.
    cleaned: u64,
    cleaned_left: u64,
    unlisted: u64,
    /// Every temporary name the journal gave (`sweep_unlisted` leaves those to `clean_temp`).
    named: HashSet<String>,
    /// Resume, discard, undo: the planned folders are swept for unlisted temporary files.
    sweep: bool,
    /// The run's start (ms since 1970).
    since_ms: i64,
    progress: Progress,
}

/// A row's results that make it done for good (resume never does it again).
fn finished(st: &RowState) -> bool {
    st.result.as_deref() == Some("done") || st.result.as_deref() == Some("skipped")
}

/// Not-done reasons a row keeps for good: the plan no longer binds it (a new plan is the way).
fn lasting(reason: Option<&str>) -> bool {
    matches!(reason, Some("changed" | "blocked" | "bad_name" | "online_only" | "encrypted" | "unreadable"))
}

impl Work<'_, '_> {
    fn put(&mut self, e: Ev) -> Result<(), Fatal> {
        // A line that cannot be written: the change it would record is not made (the caller
        // writes before), and the run stops.
        self.log.put(&e).map_err(|err| Fatal(Failure::new("io", "The run's journal could not be written, so the run stopped there.").with_detail(core::os_words(&err))))?;
        if let Some(st) = self.st.get_mut(e.row()) {
            e.apply(st);
        }
        Ok(())
    }

    fn result(&mut self, row: usize, out: &Out) -> Result<(), Fatal> {
        match out {
            Out::Done("skipped") => self.put(Ev::Result { row: row as u32, result: "skipped".into(), reason: None }),
            Out::Done(_) => self.put(Ev::Result { row: row as u32, result: "done".into(), reason: None }),
            Out::DoneNote(_, note) => self.put(Ev::Result { row: row as u32, result: "done".into(), reason: Some(note.to_string()) }),
            Out::NotDone(reason, _) => self.put(Ev::Result { row: row as u32, result: "not_done".into(), reason: Some(reason.to_string()) }),
            Out::Halted => Ok(()),
        }
    }

    /// The destination folder `rel`, held (the one held before let go first).
    fn dest_folder(&mut self, rel: &Path) -> Result<HANDLE, Open> {
        if let Some((p, h)) = &self.dfold
            && p == rel
        {
            return Ok(h.raw());
        }
        self.dfold = None;
        let h = self.proven.dest.open(rel)?;
        let r = h.raw();
        self.dfold = Some((rel.to_path_buf(), h));
        Ok(r)
    }

    /// The source folder of row `i` and the name of its source in it.
    fn source_folder(&mut self, i: usize) -> Result<(HANDLE, OsString), Open> {
        let l = &self.laid[i];
        let root = &self.proven.sources[l.source];
        let (key, name) = match (&l.src, root.what) {
            (SrcAt::Root, What::File) => ((l.source, PathBuf::from("\u{0}file")), root.file_name().ok_or(Open::Missing)?),
            (SrcAt::Root, What::Folder) => return Err(Open::NotFolder),
            (SrcAt::In { dir, name }, _) => ((l.source, dir.clone()), name.clone()),
        };
        if let Some((k, h)) = &self.sfold
            && *k == key
        {
            return Ok((h.raw(), name));
        }
        self.sfold = None;
        let h = match &l.src {
            SrcAt::Root => root.open(Path::new(""))?,
            SrcAt::In { dir, .. } => root.open(dir)?,
        };
        let r = h.raw();
        self.sfold = Some((key, h));
        Ok((r, name))
    }

    fn let_go(&mut self) {
        self.dfold = None;
        self.sfold = None;
    }

    /// A temporary file the journal names, removed: only a regular file with one name, with the
    /// identity the journal recorded when it has one; a temporary file gone already, whose
    /// identity now names the row's target, was placed by the run that was killed (recorded so).
    fn clean_temp(&mut self, row: usize) -> Result<(), Fatal> {
        let Some((name, id)) = self.st[row].temp.clone() else { return Ok(()) };
        // Only exactly this run's temporary name, one plain name, is ever opened (COPYW-N-1; the
        // journal's lines were judged when read, and again here).
        if !temp_ok(&self.run, &name) {
            self.cleaned_left += 1;
            return Ok(());
        }
        let l = self.laid[row].clone();
        let folder = match self.dest_folder(&l.tdir) {
            Ok(h) => h,
            Err(Open::Root(w)) => return Err(Fatal(root_failure(w))),
            Err(_) => {
                self.cleaned_left += 1;
                return Ok(());
            }
        };
        let n = units(OsStr::new(&name));
        match nt_open(folder, &n, DELETE | READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS) {
            Ok(h) => {
                let ok = info(raw(&h)).is_ok_and(|i| !i.is_link() && i.attrs & A_REPARSE == 0 && i.links == 1 && id.as_deref().is_none_or(|want| i.id.map(comp::id_text).as_deref() == Some(want)));
                if ok && delete_by(raw(&h)).is_ok() {
                    drop(h);
                    self.put(Ev::Gone { row: row as u32, name })?;
                    self.cleaned += 1;
                } else {
                    self.cleaned_left += 1;
                }
            }
            Err(ST_NAME_NOT_FOUND) => {
                // Gone: placed under its target by the attempt that was killed, or never made.
                let target = units(&l.tname);
                // Only a file row the plan copies (or replaces) can have been placed; its made line is
                // this run's own for this row (`made_ids`).
                let file_row = !l.dir && matches!(l.ask, Ask::Copy | Ask::KeepBoth | Ask::Replace);
                let placed = id.as_deref().filter(|want| file_row && self.st[row].made_ids.iter().any(|m| m == want)).and_then(|want| {
                    let h = nt_open(folder, &target, READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS).ok()?;
                    let i = info(raw(&h)).ok()?;
                    (i.id.map(comp::id_text).as_deref() == Some(want) && !i.is_link()).then_some(i)
                });
                match placed {
                    Some(i) => self.put(Ev::Placed { row: row as u32, id: comp::id_text(i.id.unwrap_or_default()), size: i.size, mtime: i.mtime, replaced: self.laid[row].ask == Ask::Replace, src: None })?,
                    None => self.put(Ev::Gone { row: row as u32, name })?,
                }
            }
            Err(_) => self.cleaned_left += 1,
        }
        Ok(())
    }

    /// Temporary files of this run that its journal does not name (a power cut lost the line, or
    /// another attempt's file), in the folders the plan writes into: listed through each folder's
    /// handle, counted (`temps_unlisted`), and removed only when the name is exactly this run's
    /// pattern, it is a regular file with one name, and it was made in this run's own time (between
    /// the run's start and now); anything else is left alone (COPYW-N-10). Only on resume, discard
    /// and undo (`sweep`).
    fn sweep_unlisted(&mut self) -> Result<(), Fatal> {
        if !self.sweep {
            return Ok(());
        }
        let mut folders: Vec<PathBuf> = vec![PathBuf::new()];
        for (i, l) in self.laid.iter().enumerate() {
            // A folder the plan merges into is there already; one it makes, once made.
            if l.dir && (l.ask == Ask::Merge || (l.ask == Ask::Make && (self.st[i].result.as_deref() == Some("done") || self.st[i].dir.is_some()))) {
                folders.push(l.tdir.join(&l.tname));
            }
        }
        let now = filetime_now();
        let since = (self.since_ms.max(0) as u64) * 10_000 + 116_444_736_000_000_000;
        for f in folders {
            let h = match self.dest_folder(&f) {
                Ok(h) => h,
                Err(Open::Root(w)) => return Err(Fatal(root_failure(w))),
                Err(_) => continue,
            };
            for (name, created) in list_files(h) {
                let text = String::from_utf16_lossy(&name);
                if !temp_ok(&self.run, &text) || self.named.contains(&text) {
                    continue;
                }
                self.unlisted += 1;
                let ours = created >= since.saturating_sub(20_000_000) && created <= now;
                let gone = ours
                    && nt_open(h, &name, DELETE | READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS)
                        .ok()
                        .is_some_and(|fh| info(raw(&fh)).is_ok_and(|i| !i.is_link() && i.attrs & A_REPARSE == 0 && i.links == 1) && delete_by(raw(&fh)).is_ok());
                if gone {
                    self.cleaned += 1;
                } else {
                    self.cleaned_left += 1;
                }
            }
        }
        Ok(())
    }

    fn halt_now(&mut self) -> bool {
        if self.halted.is_none() {
            self.halted = (self.hooks.halt)();
        }
        self.halted.is_some()
    }

    fn tell(&mut self, current: Option<usize>) {
        self.progress.current = current.map(|i| {
            let (s, _) = core::lossy_os(self.plan.rows[i].rel.as_os_str());
            let s: String = s.chars().filter(|c| *c >= ' ').take(CURRENT_CAP).collect();
            s
        });
        (self.hooks.progress)(&self.progress);
    }

    /// Every row not finished, in the plan's order.
    fn run_rows(&mut self, retry: bool) -> Result<(), Fatal> {
        // A kill's leftovers first: temporary files the journal names, and placed copies whose
        // record was the last thing lost.
        for i in 0..self.laid.len() {
            if self.st[i].temp.is_some() {
                self.clean_temp(i)?;
            }
        }
        self.sweep_unlisted()?;
        self.let_go();
        for i in 0..self.laid.len() {
            if self.halt_now() {
                break;
            }
            let st = &self.st[i];
            if finished(st) {
                continue;
            }
            if st.result.as_deref() == Some("not_done") && (!retry || lasting(st.reason.as_deref())) {
                continue;
            }
            self.tell(Some(i));
            let base = self.progress.bytes_done;
            let out = self.row(i);
            self.progress.bytes_done = base;
            let out = out?;
            if out == Out::Halted {
                break;
            }
            self.result(i, &out)?;
            if matches!(out, Out::Done(_) | Out::DoneNote(..)) {
                self.progress.rows_done += 1;
                if !self.laid[i].dir && matches!(self.laid[i].ask, Ask::Copy | Ask::Replace | Ask::KeepBoth) {
                    self.progress.bytes_done += self.plan.rows[i].size;
                }
            }
            self.tell(None);
        }
        self.let_go();
        // A move's emptied source folders, deepest first, once nothing of the plan is left to do.
        if self.plan.mode == "move" && self.halted.is_none() && (0..self.laid.len()).all(|i| finished(&self.st[i])) {
            for i in (0..self.laid.len()).rev() {
                if self.laid[i].dir && matches!(self.laid[i].ask, Ask::Make | Ask::Merge) && !self.st[i].source_folder_gone {
                    self.remove_source_folder(i)?;
                }
            }
            self.let_go();
        }
        Ok(())
    }

    /// One row.
    fn row(&mut self, i: usize) -> Result<Out, Fatal> {
        let l = self.laid[i].clone();
        if l.ask == Ask::Skip {
            return Ok(Out::Done("skipped"));
        }
        // A row in a folder that was not made or reached: not done with it.
        if let Some(p) = l.parent
            && !matches!(self.st[p].result.as_deref(), Some("done"))
            && matches!(self.laid[p].ask, Ask::Make | Ask::Merge)
        {
            return Ok(Out::NotDone("folder_not_done", None));
        }
        match l.ask {
            Ask::Skip => Ok(Out::Done("skipped")),
            Ask::Unreadable => Ok(Out::NotDone("unreadable", None)),
            Ask::Never => Ok(Out::NotDone("unreadable", Some("the plan did not settle this row".into()))),
            Ask::Make => self.make(i),
            Ask::Merge => self.merge(i),
            Ask::Copy | Ask::KeepBoth | Ask::Replace => self.file(i),
        }
    }

    fn make(&mut self, i: usize) -> Result<Out, Fatal> {
        let l = self.laid[i].clone();
        if bad_name(&l.tname) {
            return Ok(Out::NotDone("bad_name", None));
        }
        let parent = match self.dest_folder(&l.tdir) {
            Ok(h) => h,
            Err(o) => return self.open_out(o),
        };
        let n = units(&l.tname);
        // A kill between the journal's "about to make" and "made": an empty plain folder at its
        // name is taken as this run's (nothing in it to lose; undo removes it only empty).
        if self.st[i].mkdir
            && self.st[i].dir.is_none()
            && let Ok(h) = open_child_dir(parent, &l.tname)
            && guard_empty(raw(&h))
            && let Some(id) = identity(raw(&h))
        {
            self.put(Ev::Dir { row: i as u32, id: comp::id_text(id), adopted: true })?;
            return Ok(Out::Done("made"));
        }
        if self.st[i].dir.is_some() {
            return Ok(Out::Done("made"));
        }
        self.put(Ev::Mkdir { row: i as u32 })?;
        dev_pause("after_mkdir_record");
        let h = match nt_open(parent, &n, LIST | TRAVERSE | READ_ATTRS | WRITE_ATTRS | SYNC, SHARE_ALL, FILE_CREATE, DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS) {
            Ok(h) => h,
            Err(ST_COLLISION) => return Ok(Out::NotDone("changed", Some("something of that name is there now".into()))),
            Err(s) => return Ok(not_done_io(&status_io(s))),
        };
        let Some(id) = identity(raw(&h)) else {
            return Ok(Out::NotDone("io", Some("the new folder's identity is not known".into())));
        };
        self.put(Ev::Dir { row: i as u32, id: comp::id_text(id), adopted: false })?;
        dev_pause("after_mkdir");
        // The source folder's hidden, system and not-indexed attributes, as the window gives them.
        if let Some(a) = self.source_dir_attrs(i)
            && a & KEEP_DIR != 0
            && let Ok(cur) = info(raw(&h))
        {
            let _ = set_basic(raw(&h), 0, (cur.attrs & !(A_DIRECTORY | A_REPARSE)) | (a & KEEP_DIR));
        }
        Ok(Out::Done("made"))
    }

    /// The attributes of row `i`'s source folder, looked at as itself.
    fn source_dir_attrs(&mut self, i: usize) -> Option<u32> {
        let l = self.laid[i].clone();
        let root = &self.proven.sources[l.source];
        match &l.src {
            SrcAt::Root => {
                let w = guard::walk(&root.checked, PERSON).ok()?;
                let h = w.folder()?;
                info(h.as_raw_handle() as HANDLE).ok().map(|x| x.attrs)
            }
            SrcAt::In { dir, name } => {
                let f = root.open(dir).ok()?;
                let h = open_child_dir(f.raw(), name).ok()?;
                info(raw(&h)).ok().map(|x| x.attrs)
            }
        }
    }

    fn merge(&mut self, i: usize) -> Result<Out, Fatal> {
        let l = self.laid[i].clone();
        let parent = match self.dest_folder(&l.tdir) {
            Ok(h) => h,
            Err(o) => return self.open_out(o),
        };
        let want = self.plan.rows[i].there_id.as_deref().and_then(parse_id);
        match open_child_dir(parent, &l.tname) {
            Ok(h) if want.is_some() && identity(raw(&h)) == want => Ok(Out::Done("merged")),
            Ok(_) => Ok(Out::NotDone("changed", Some("another folder has that name now".into()))),
            Err(Open::Link) => Ok(Out::NotDone("blocked", Some("a link is there now".into()))),
            Err(Open::Missing) => Ok(Out::NotDone("changed", Some("the folder there is gone".into()))),
            Err(Open::NotFolder) => Ok(Out::NotDone("changed", Some("a file is there now".into()))),
            Err(o) => self.open_out(o),
        }
    }

    /// A folder not reached, as a row's outcome (a root that changed stops the run).
    fn open_out(&mut self, o: Open) -> Result<Out, Fatal> {
        match o {
            Open::Root(w) => Err(Fatal(root_failure(w))),
            Open::Link => Ok(Out::NotDone("blocked", Some("a link on the way".into()))),
            Open::Missing => Ok(Out::NotDone("changed", Some("its folder is gone".into()))),
            Open::NotFolder => Ok(Out::NotDone("changed", Some("a file is where its folder was".into()))),
            Open::Io(e) => Ok(not_done_io(&e)),
        }
    }

    /// A file row: copy, keep beside, or replace.
    fn file(&mut self, i: usize) -> Result<Out, Fatal> {
        let l = self.laid[i].clone();
        let row = self.plan.rows[i].clone();
        if bad_name(&l.tname) {
            return Ok(Out::NotDone("bad_name", None));
        }
        // A copy placed by an attempt killed before its outcome: done; a move's original then goes.
        if let Some(p) = self.st[i].placed.clone() {
            if self.plan.mode == "move" && !self.st[i].source_gone {
                return self.finish_move(i, &p, None, true);
            }
            return Ok(Out::Done(if row.action == "replace" { "replaced" } else { "copied" }));
        }
        // The source, as itself.
        let (sfolder, sname) = match self.source_folder(i) {
            Ok(x) => x,
            Err(o) => return self.open_out(o),
        };
        let look = match nt_open(sfolder, &units(&sname), READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS) {
            Ok(h) => h,
            Err(ST_NAME_NOT_FOUND | ST_PATH_NOT_FOUND | ST_DELETE_PENDING) => return Ok(Out::NotDone("changed", Some("the source is gone".into()))),
            Err(ST_IS_A_DIRECTORY) => return Ok(Out::NotDone("changed", Some("the source is a folder now".into()))),
            Err(ST_SHARING) => return Ok(Out::NotDone("in_use", None)),
            Err(ST_DENIED) => return Ok(Out::NotDone("denied", None)),
            Err(ST_NAME_INVALID) => return Ok(Out::NotDone("bad_name", None)),
            Err(s) => return Ok(not_done_io(&status_io(s))),
        };
        let si = match info(raw(&look)) {
            Ok(x) => x,
            Err(e) => return Ok(not_done_io(&e)),
        };
        if si.is_link() || si.is_dir() {
            return Ok(Out::NotDone("changed", Some("the source is a link now".into())));
        }
        if si.placeholder() {
            return Ok(Out::NotDone("online_only", None));
        }
        if si.attrs & A_ENCRYPTED != 0 {
            return Ok(Out::NotDone("encrypted", None));
        }
        let want_id = row.id.as_deref().and_then(parse_id);
        if si.size != row.size || si.mtime != row.mtime || (want_id.is_some() && si.id != want_id) || (row.id.is_some() && want_id.is_none()) {
            return Ok(Out::NotDone("changed", Some("the source is not the file the plan saw (size, time or identity)".into())));
        }
        // The target, as the plan saw it.
        let dfolder = match self.dest_folder(&l.tdir) {
            Ok(h) => h,
            Err(o) => return self.open_out(o),
        };
        let target = units(&l.tname);
        let replace = row.action == "replace";
        match self.check_target(dfolder, &target, replace, &row) {
            Ok(()) => {}
            Err(out) => return Ok(out),
        }
        // The temporary file: its name in the journal first, then made new by the folder's handle.
        let tname = format!(".vibecopy-{}-{}.part", self.run, random_hex());
        self.put(Ev::Temp { row: i as u32, name: tname.clone() })?;
        dev_pause("after_temp_record");
        let temp = match nt_open(dfolder, &units(OsStr::new(&tname)), GENERIC_WRITE | DELETE | READ_ATTRS | WRITE_ATTRS | SYNC, 1, FILE_CREATE, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS) {
            Ok(h) => h,
            Err(s) => {
                self.put(Ev::Gone { row: i as u32, name: tname })?;
                return Ok(not_done_io(&status_io(s)));
            }
        };
        let temp_id = identity(raw(&temp));
        self.put(Ev::Made { row: i as u32, name: tname.clone(), id: temp_id.map(comp::id_text).unwrap_or_default() })?;
        dev_pause("after_temp");
        let copied = self.copy_into(&look, &si, &temp);
        let fail = |w: &mut Work, out: Out| -> Result<Out, Fatal> {
            let _ = delete_by(raw(&temp));
            w.put(Ev::Gone { row: i as u32, name: tname.clone() })?;
            Ok(out)
        };
        let ea_ok = match copied {
            Ok(ea) => ea,
            Err(out) => {
                let r = fail(self, out);
                drop(temp);
                return r;
            }
        };
        // Verify: both sides hashed through their handles (the copy flushed and read past the
        // cache), as the window's Verify does.
        let mut hashed = None;
        if self.verify {
            match self.hash_both(&look, &temp, si.size) {
                Ok(Some(same)) => hashed = Some(same),
                Ok(None) => {
                    let r = fail(self, Out::Halted);
                    drop(temp);
                    return r;
                }
                Err(e) => {
                    let r = fail(self, not_done_io(&e));
                    drop(temp);
                    return r;
                }
            }
            if hashed == Some(false) {
                let r = fail(self, Out::NotDone("verify_failed", None));
                drop(temp);
                return r;
            }
        }
        // The source once more: changed while it was read (or hashed)?
        match info(raw(&look)) {
            Ok(now) if now.stamp() == si.stamp() => {}
            _ => {
                let r = fail(self, Out::NotDone("changed_while_reading", None));
                drop(temp);
                return r;
            }
        }
        let ti = match info(raw(&temp)) {
            Ok(x) => x,
            Err(e) => {
                let r = fail(self, not_done_io(&e));
                drop(temp);
                return r;
            }
        };
        if ti.size != si.size || ti.mtime != si.mtime {
            let r = fail(self, Out::NotDone("io", Some("the copy is not whole".into())));
            drop(temp);
            return r;
        }
        dev_pause("before_place");
        // Into place, by handle.
        let placed = if replace { self.replace_target(&temp, dfolder, &target, &row, &tname) } else { rename_by(raw(&temp), dfolder, &target, false).map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists { Out::NotDone("changed", Some("something of that name is there now".into())) } else { not_done_io(&e) }) };
        if let Err(out) = placed {
            let r = fail(self, out);
            drop(temp);
            return r;
        }
        drop(temp);
        let id = comp::id_text(ti.id.or(temp_id).unwrap_or_default());
        // The original as it was read, into the placed line: a move deletes it later only when it is
        // still exactly that (COPYW-N-3).
        let src = si.id.map(|sid| SrcStamp { id: comp::id_text(sid), size: si.size, mtime: si.mtime, ctime: si.ctime });
        let rec = PlacedRec { id: id.clone(), size: ti.size, mtime: ti.mtime, replaced: replace, src: src.clone() };
        self.put(Ev::Placed { row: i as u32, id, size: ti.size, mtime: ti.mtime, replaced: replace, src })?;
        dev_pause("after_place");
        if self.plan.mode == "move" {
            return self.finish_move(i, &rec, Some((look, si, hashed)), ea_ok);
        }
        if !ea_ok {
            return Ok(Out::DoneNote(if replace { "replaced" } else { "copied" }, "ea_not_copied"));
        }
        Ok(Out::Done(if replace { "replaced" } else { "copied" }))
    }

    /// The target is as the plan saw it: absent for a new file; for a replace the same file
    /// (identity, size, time). A link there is `blocked`.
    fn check_target(&self, folder: HANDLE, target: &[u16], replace: bool, row: &crate::companion::PlanRow) -> Result<(), Out> {
        match nt_open(folder, target, READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, OPEN_REPARSE | SYNCHRONOUS) {
            Err(ST_NAME_NOT_FOUND) if !replace => Ok(()),
            Err(ST_NAME_NOT_FOUND) => Err(Out::NotDone("changed", Some("the file it would replace is gone".into()))),
            Err(ST_PATH_NOT_FOUND) => Err(Out::NotDone("changed", Some("its folder is gone".into()))),
            Err(s) => Err(not_done_io(&status_io(s))),
            Ok(h) => {
                let i = info(raw(&h)).map_err(|e| not_done_io(&e))?;
                if i.is_link() {
                    return Err(Out::NotDone("blocked", Some("a link is there".into())));
                }
                if !replace {
                    return Err(Out::NotDone("changed", Some("something of that name is there now".into())));
                }
                let want = row.there_id.as_deref().and_then(parse_id);
                let there = row.there.as_ref();
                if i.is_dir() || want.is_none() || i.id != want || there.is_none_or(|t| t.size != i.size || t.mtime != i.mtime) {
                    return Err(Out::NotDone("changed", Some("the file there is not the one the plan saw".into())));
                }
                Ok(())
            }
        }
    }

    /// The temporary file in the place of the plan's file: that file opened as itself and held
    /// against writers (read-data access shared only for reading and deleting: a program that
    /// opens it for writing meanwhile is refused), compared once more, then replaced in one step
    /// (POSIX semantics where the file system has them); afterwards the held file must have lost
    /// its name (its link count 0): else another file took the name between the check and the
    /// rename (it was renamed away and something else put there), the row is `changed` and the
    /// copy is taken back (COPYW-N-5). Where the file system has no POSIX rename, the hold is let go
    /// and the classic replace runs: that moment is not covered.
    fn replace_target(&self, temp: &OwnedHandle, folder: HANDLE, target: &[u16], row: &crate::companion::PlanRow, tname: &str) -> Result<(), Out> {
        const READ_DATA: u32 = 0x1;
        let held = match nt_open(folder, target, READ_DATA | READ_ATTRS | SYNC, SHARE_READ_DELETE, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS) {
            Ok(h) => h,
            Err(ST_SHARING) => return Err(Out::NotDone("in_use", Some("the file it would replace is open for writing".into()))),
            Err(ST_NAME_NOT_FOUND) => return Err(Out::NotDone("changed", Some("the file it would replace is gone".into()))),
            Err(s) => return Err(not_done_io(&status_io(s))),
        };
        let i = info(raw(&held)).map_err(|e| not_done_io(&e))?;
        let want = row.there_id.as_deref().and_then(parse_id);
        if i.is_link() || want.is_none() || i.id != want || row.there.as_ref().is_none_or(|t| t.size != i.size || t.mtime != i.mtime) {
            return Err(Out::NotDone("changed", Some("the file there is not the one the plan saw".into())));
        }
        match replace_by(raw(temp), folder, target) {
            Ok(()) => {
                if info(raw(&held)).is_ok_and(|now| now.links == 0) {
                    return Ok(());
                }
                // Another file had taken the name: the copy goes back under its temporary name (the
                // caller removes it).
                let _ = rename_by(raw(temp), folder, &units(OsStr::new(tname)), false);
                Err(Out::NotDone("changed", Some("another file took the name while it was being replaced".into())))
            }
            Err(e) if matches!(e.raw_os_error(), Some(1 | 50 | 87 | 124)) => {
                drop(held);
                rename_by(raw(temp), folder, target, true).map_err(|e| not_done_io(&e))
            }
            Err(e) => Err(not_done_io(&e)),
        }
    }

    /// The source's bytes, then its named streams, its extended attributes, then its attributes and
    /// modified time, into the temporary file; a stop asked between chunks (the time limit acts
    /// only between files: a file once begun is finished, COPYW-N-7). Ok(false): every byte and
    /// stream is there but its extended attributes could not be carried over.
    fn copy_into(&mut self, look: &OwnedHandle, si: &Info, temp: &OwnedHandle) -> Result<bool, Out> {
        let mut src = reopen(raw(look), GENERIC_READ, SHARE_ALL, 0x0800_0000 /* SEQUENTIAL_SCAN */ | 0x0020_0000 /* OPEN_REPARSE_POINT */).map_err(|e| match e.raw_os_error() {
            Some(32 | 33) => Out::NotDone("in_use", None),
            Some(5) => Out::NotDone("denied", None),
            _ => not_done_io(&e),
        })?;
        // SAFETY: the temporary file's handle stays open while this File lives (ManuallyDrop: it is
        // not closed here, its OwnedHandle closes it).
        let mut dst = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_handle(raw(temp) as _) });
        let mut buf = vec![0u8; CHUNK];
        let mut total = 0u64;
        let mut first = true;
        loop {
            if self.stop_now() {
                return Err(Out::Halted);
            }
            let n = match src.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(read_out(&e)),
            };
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).map_err(|e| write_out(&e))?;
            total += n as u64;
            // How far a big file is, for a background run's file (its hook saves at most once a
            // second); the row's own count is set again when it ends.
            self.progress.bytes_done += n as u64;
            (self.hooks.progress)(&self.progress);
            if first && total < si.size {
                first = false;
                dev_pause("mid_copy");
            }
        }
        if total != si.size {
            return Err(Out::NotDone("changed_while_reading", None));
        }
        // The named streams, as the window's engine carries them (the Mark of the Web among them),
        // each opened relative to the file's own handle (`:name:$DATA`), never by a path.
        let names = streams(raw(look)).map_err(|e| not_done_io(&e))?;
        for name in names {
            let s = nt_open(src.as_raw_handle() as HANDLE, &name, GENERIC_READ | SYNC, SHARE_ALL, FILE_OPEN, NON_DIRECTORY_FILE | SYNCHRONOUS).map_err(|s| not_done_io(&status_io(s)))?;
            // Shared every way: the temporary file is open with delete access, and NTFS weighs a
            // stream's open against the whole file's delete sharing.
            let d = nt_open(raw(temp), &name, GENERIC_WRITE | SYNC, SHARE_ALL, FILE_CREATE, NON_DIRECTORY_FILE | SYNCHRONOUS).map_err(|s| not_done_io(&status_io(s)))?;
            let (mut sf, mut df) = (std::fs::File::from(s), std::fs::File::from(d));
            std::io::copy(&mut sf, &mut df).map_err(|e| write_out(&e))?;
        }
        // Extended attributes (WSL keeps Linux permissions there), as the window's engine carries
        // them, through the two handles; checked present on the copy (COPYW-N-6).
        let eas = copy_eas(src.as_raw_handle() as HANDLE, raw(temp));
        set_basic(raw(temp), si.mtime, si.attrs & KEEP_FILE).map_err(|e| not_done_io(&e))?;
        Ok(eas)
    }

    /// A stop asked of a background run (never the time limit, which acts between files).
    fn stop_now(&mut self) -> bool {
        if self.halted == Some(Halt::Stop) {
            return true;
        }
        if (self.hooks.halt)() == Some(Halt::Stop) {
            self.halted = Some(Halt::Stop);
            return true;
        }
        false
    }

    /// SHA-256 of the source (opened again from its handle, past the cache when big, as the
    /// window) and of the copy (flushed, opened again from its handle past the cache at every size,
    /// FS7): Some(same), or None when a stop ended it.
    fn hash_both(&mut self, look: &OwnedHandle, temp: &OwnedHandle, size: u64) -> std::io::Result<Option<bool>> {
        use windows_sys::Win32::Storage::FileSystem::FlushFileBuffers;
        // SAFETY: the temporary file's open handle (written through it).
        if unsafe { FlushFileBuffers(raw(temp)) } == 0 {
            let e = std::io::Error::last_os_error();
            if !matches!(e.raw_os_error(), Some(1 | 50)) {
                return Err(e);
            }
        }
        self.hash_pair(raw(look), SHARE_ALL, size, raw(temp), SHARE_ALL)
    }

    /// SHA-256 of two open files, each read through a handle opened again from its own (the first
    /// past the cache when big, the second always: what is on the drive); a stop ends it (None).
    fn hash_pair(&mut self, a: HANDLE, a_share: u32, size: u64, b: HANDLE, b_share: u32) -> std::io::Result<Option<bool>> {
        const NO_BUFFERING: u32 = 0x2000_0000;
        const SEQUENTIAL: u32 = 0x0800_0000;
        let ctl = crate::copy::Control::default();
        let halt = self.hooks.halt;
        let brake = |_: u64| {
            if halt() == Some(Halt::Stop) {
                ctl.pause();
            }
        };
        let big = if size >= crate::copy::BIG { NO_BUFFERING } else { 0 };
        let s = reopen(a, GENERIC_READ, a_share, SEQUENTIAL | big | 0x0020_0000)?;
        let x = crate::verify::hash_open(s, &ctl, &brake)?;
        let t = reopen(b, GENERIC_READ, b_share, SEQUENTIAL | NO_BUFFERING | 0x0020_0000)?;
        let y = crate::verify::hash_open(t, &ctl, &brake)?;
        if ctl.paused() {
            self.halted = Some(Halt::Stop);
        }
        Ok(match (x, y) {
            (Some(x), Some(y)) => Some(x == y),
            _ => None,
        })
    }

    /// A move's original deleted once its copy is in place and checked, only when the window's own
    /// rule says so (`move_::may_delete_source`), never on an assumption (COPYW-N-3):
    /// - the copy at the target must still be the one placed (identity, size, time);
    /// - the original, opened for deleting it and held against writers, must still be exactly the
    ///   file the copy read: identity, size, modified AND change time as the placed line recorded
    ///   them (or as this attempt read them); a placed line without that stamp (one recovered after
    ///   a kill) never lets an original go;
    /// - with verify on, an original not hashed in this attempt (a resume) is hashed again against
    ///   the copy in place, through those held handles;
    /// - its extended attributes were carried over (else `ea_not_copied`).
    ///
    /// Anything short of that keeps the original (`source_kept`, with the reason).
    fn finish_move(&mut self, i: usize, placed: &PlacedRec, read: Option<(OwnedHandle, Info, Option<bool>)>, ea_ok: bool) -> Result<Out, Fatal> {
        const READ_DATA: u32 = 0x1;
        if !ea_ok {
            return Ok(Out::DoneNote("source_kept", "ea_not_copied"));
        }
        let row = self.plan.rows[i].clone();
        let (tdir, tname) = (self.laid[i].tdir.clone(), self.laid[i].tname.clone());
        let dfolder = match self.dest_folder(&tdir) {
            Ok(h) => h,
            Err(Open::Root(w)) => return Err(Fatal(root_failure(w))),
            Err(_) => return Ok(Out::DoneNote("source_kept", "copy_changed")),
        };
        let copy = match nt_open(dfolder, &units(&tname), READ_DATA | READ_ATTRS | SYNC, SHARE_READ_DELETE, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS) {
            Ok(h) => h,
            Err(_) => return Ok(Out::DoneNote("source_kept", "copy_changed")),
        };
        if !info(raw(&copy)).is_ok_and(|t| !t.is_link() && t.id.map(comp::id_text).as_deref() == Some(placed.id.as_str()) && t.size == placed.size && t.mtime == placed.mtime) {
            return Ok(Out::DoneNote("source_kept", "copy_changed"));
        }
        let (sfolder, sname) = match self.source_folder(i) {
            Ok(x) => x,
            Err(Open::Root(w)) => return Err(Fatal(root_failure(w))),
            Err(_) => return Ok(Out::DoneNote("source_kept", "changed")),
        };
        // The original as the copy read it: this attempt's read, else the placed line's stamp.
        let (stamp, hashed_then) = match read {
            Some((look, si, hashed)) => {
                drop(look);
                (Some(si.stamp()), Some(hashed))
            }
            None => (placed.src.as_ref().and_then(|s| parse_id(&s.id).map(|id| (s.size, s.mtime, s.ctime, Some(id)))), None),
        };
        dev_pause("before_source_delete");
        let del = match nt_open(sfolder, &units(&sname), DELETE | READ_DATA | READ_ATTRS | SYNC, SHARE_READ_DELETE, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS) {
            Ok(h) => h,
            Err(ST_SHARING) => return Ok(Out::DoneNote("source_kept", "in_use")),
            Err(_) => return Ok(Out::DoneNote("source_kept", "changed")),
        };
        let Ok(now) = info(raw(&del)) else { return Ok(Out::DoneNote("source_kept", "changed")) };
        let want_id = row.id.as_deref().and_then(parse_id);
        let unchanged = stamp.is_some_and(|s| now.stamp() == s) && !now.is_link() && now.attrs & A_REPARSE == 0 && now.size == row.size && now.mtime == row.mtime && (want_id.is_none() || now.id == want_id);
        if !unchanged {
            return Ok(Out::DoneNote("source_kept", "changed"));
        }
        let hashed = match hashed_then {
            Some(h) => h,
            // A resume: the original hashed again against the copy in place.
            None if self.verify => match self.hash_pair(raw(&del), SHARE_READ_DELETE, now.size, raw(&copy), SHARE_READ_DELETE) {
                Ok(Some(same)) => Some(same),
                Ok(None) => return Ok(Out::Halted),
                Err(_) => None,
            },
            None => None,
        };
        let e = crate::move_::Evidence { copied: true, placed: true, quick: placed.size == now.size && placed.mtime == now.mtime, verify_on: self.verify, hashed, source_unchanged: unchanged };
        if !crate::move_::may_delete_source(&e) {
            return Ok(Out::DoneNote("source_kept", if self.verify && hashed != Some(true) { "not_verified" } else { "changed" }));
        }
        if delete_by(raw(&del)).is_err() {
            return Ok(Out::DoneNote("source_kept", "in_use"));
        }
        drop(del);
        drop(copy);
        self.put(Ev::SourceGone { row: i as u32 })?;
        dev_pause("after_source_delete");
        Ok(Out::Done("moved"))
    }

    /// A move's source folder removed when it is empty and is still the plan's folder.
    fn remove_source_folder(&mut self, i: usize) -> Result<(), Fatal> {
        let l = self.laid[i].clone();
        let root = &self.proven.sources[l.source];
        let want = self.plan.rows[i].id.as_deref().and_then(parse_id);
        let gone = match &l.src {
            SrcAt::Root => {
                // The source folder itself: from its own parent, by its stored name.
                let Some(parent) = root.checked.parent() else { return Ok(()) };
                let Ok(w) = guard::walk(&root.checked, PERSON) else { return Ok(()) };
                let Some(name) = w.names().last().cloned() else { return Ok(()) };
                drop(w);
                let Ok(pw) = guard::walk(&parent, PERSON) else { return Ok(()) };
                let Some(ph) = pw.folder() else { return Ok(()) };
                drop_empty_folder(ph.as_raw_handle() as HANDLE, &name, want)
            }
            SrcAt::In { dir, name } => {
                let Ok(f) = root.open(dir) else { return Ok(()) };
                drop_empty_folder(f.raw(), name, want)
            }
        };
        if gone {
            self.put(Ev::SourceFolderGone { row: i as u32 })?;
        }
        Ok(())
    }
}

/// A folder `name` in `parent` removed when it is empty, a plain folder, and (when known) the
/// identity given: opened as itself for deleting, marked deleted on its handle (a folder with
/// anything in it refuses the mark).
fn drop_empty_folder(parent: HANDLE, name: &OsStr, want: Option<(u64, [u8; 16])>) -> bool {
    let Ok(h) = nt_open(parent, &units(name), DELETE | LIST | READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS) else { return false };
    let Ok(i) = info(raw(&h)) else { return false };
    if i.attrs & A_REPARSE != 0 || !i.is_dir() || (want.is_some() && i.id != want) || !guard_empty(raw(&h)) {
        return false;
    }
    delete_by(raw(&h)).is_ok()
}

/// Now as FILETIME ticks.
fn filetime_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64 / 100) + 116_444_736_000_000_000
}

/// The open folder's plain files (no folder, no reparse point): names and creation times, read
/// through its handle (at most 100 000 entries).
fn list_files(h: HANDLE) -> Vec<(Vec<u16>, u64)> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ID_BOTH_DIR_INFO, FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo, GetFileInformationByHandleEx};
    let mut out = Vec::new();
    let mut buf = vec![0u64; 8 * 1024];
    let mut first = true;
    while out.len() < 100_000 {
        let class = if first { FileIdBothDirectoryRestartInfo } else { FileIdBothDirectoryInfo };
        first = false;
        // SAFETY: an open folder handle (listing access) and an 8-byte aligned buffer of the size given.
        if unsafe { GetFileInformationByHandleEx(h, class, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32) } == 0 {
            break;
        }
        let base = buf.as_ptr() as *const u8;
        let mut at = 0usize;
        loop {
            // SAFETY: Windows filled whole entries from `base`; each says where the next is.
            let e = unsafe { std::ptr::read_unaligned(base.add(at) as *const FILE_ID_BOTH_DIR_INFO) };
            let name_at = std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
            // SAFETY: the entry's name inside the buffer.
            let name = unsafe { std::slice::from_raw_parts(base.add(at + name_at) as *const u16, e.FileNameLength as usize / 2) };
            if e.FileAttributes & (A_DIRECTORY | A_REPARSE) == 0 {
                out.push((name.to_vec(), e.CreationTime.max(0) as u64));
            }
            if e.NextEntryOffset == 0 {
                break;
            }
            at += e.NextEntryOffset as usize;
        }
    }
    out
}

/// Whether the open folder has nothing in it (its listing, through its handle).
fn guard_empty(h: HANDLE) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ID_BOTH_DIR_INFO, FileIdBothDirectoryRestartInfo, GetFileInformationByHandleEx};
    let mut buf = vec![0u64; 1024];
    // SAFETY: an open folder handle (listing access) and an 8-byte aligned buffer of the size given.
    if unsafe { GetFileInformationByHandleEx(h, FileIdBothDirectoryRestartInfo, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32) } == 0 {
        return std::io::Error::last_os_error().raw_os_error() == Some(18);
    }
    let base = buf.as_ptr() as *const u8;
    let mut at = 0usize;
    loop {
        // SAFETY: Windows filled whole entries from `base`; each says where the next is.
        let e = unsafe { std::ptr::read_unaligned(base.add(at) as *const FILE_ID_BOTH_DIR_INFO) };
        let name_at = std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
        // SAFETY: the entry's name inside the buffer.
        let name = unsafe { std::slice::from_raw_parts(base.add(at + name_at) as *const u16, e.FileNameLength as usize / 2) };
        if name != [46] && name != [46, 46] {
            return false;
        }
        if e.NextEntryOffset == 0 {
            return true;
        }
        at += e.NextEntryOffset as usize;
    }
}

/// A row's outcome for Windows' error.
fn not_done_io(e: &std::io::Error) -> Out {
    match e.raw_os_error() {
        Some(32 | 33) => Out::NotDone("in_use", None),
        Some(5) => Out::NotDone("denied", None),
        Some(39 | 112 | 1295) => Out::NotDone("disk_full", None),
        Some(206) => Out::NotDone("bad_name", Some("too long for the destination".into())),
        Some(123) => Out::NotDone("bad_name", Some("the destination does not take this name".into())),
        _ => Out::NotDone("io", Some(core::os_words(e))),
    }
}

fn read_out(e: &std::io::Error) -> Out {
    match e.raw_os_error() {
        Some(33) => Out::NotDone("in_use", None),
        Some(23) => Out::NotDone("io", Some("the disk could not read it".into())),
        _ => not_done_io(e),
    }
}

fn write_out(e: &std::io::Error) -> Out {
    not_done_io(e)
}

/// A root that is no longer the plan's, met while working: the run stops.
fn root_failure(word: &'static str) -> Failure {
    match word {
        "changed" | "gone" | "not_a_folder" => Failure::new("changed", "The destination or a source folder is no longer the one the plan was made for, so the run stopped there (the rest waits: resume once it is back, or discard).").with_state("root_changed"),
        "network" | "device" => Failure::refused("The destination or a source is no longer on this PC's own disks, so the run stopped there.", "needs_window"),
        w => Failure::refused("The destination or a source folder could not be walked to as itself, so the run stopped there.", core::declared_state(&comp::APP, w).unwrap_or("root_changed")),
    }
}

// ---------- counts and the result ----------

fn counts(plan: &PlanFile, laid: &[Laid], st: &[RowState]) -> Counts {
    let mut c = Counts { rows: laid.len() as u64, ..Counts::default() };
    for (i, l) in laid.iter().enumerate() {
        let s = &st[i];
        match (s.result.as_deref(), l.ask) {
            (_, Ask::Skip) => c.skipped += 1,
            (Some("done"), a) => {
                c.done += 1;
                match a {
                    Ask::Make => c.made += 1,
                    Ask::Merge => c.merged += 1,
                    Ask::Replace => c.replaced += 1,
                    _ => c.copied += 1,
                }
                if !l.dir && matches!(a, Ask::Copy | Ask::Replace | Ask::KeepBoth) {
                    c.bytes += plan.rows[i].size;
                    if plan.mode == "move" {
                        if s.source_gone {
                            c.moved += 1;
                        } else {
                            c.source_kept += 1;
                        }
                    }
                }
            }
            (Some("not_done"), _) => {
                c.not_done += 1;
                if s.reason.as_deref() == Some("changed") {
                    c.changed += 1;
                }
            }
            _ => c.left += 1,
        }
    }
    c
}

/// `counts` as the results and a background run's file show them.
pub fn counts_j_pub(c: &Counts) -> J {
    counts_j(c)
}

fn counts_j(c: &Counts) -> J {
    obj! {
        "rows": c.rows, "done": c.done, "copied": c.copied, "replaced": c.replaced, "made": c.made, "merged": c.merged,
        "moved": c.moved, "source_kept": c.source_kept, "skipped": c.skipped, "not_done": c.not_done, "changed": c.changed, "left": c.left,
    }
}

/// Why a run cannot be undone (None: it can): from the plan's mode and rule (undo itself passes the
/// plan's, re-loaded and compared with the head; history shows the head's) and the run's state.
pub(crate) fn undo_why(mode: &str, if_exists: &str, state: &str) -> Option<&'static str> {
    if mode == "move" {
        Some("move_run")
    } else if matches!(if_exists, "overwrite" | "overwrite-older") {
        Some("overwrite_rule")
    } else if state == "undone" {
        Some("undone")
    } else {
        None
    }
}

/// The rows as listed: not done first, then left, then done; `--limit` rows at most.
fn rows_j(plan: &PlanFile, laid: &[Laid], st: &[RowState], limit: usize) -> (Vec<J>, usize) {
    let rank = |i: usize| match (st[i].result.as_deref(), laid[i].ask) {
        (_, Ask::Skip) => 4,
        (Some("not_done"), _) => 0,
        (None, _) => 1,
        (Some("done"), _) => 2,
        _ => 3,
    };
    let mut order: Vec<usize> = (0..laid.len()).collect();
    order.sort_by_key(|&i| (rank(i), i));
    let total = order.len();
    let mut out = Vec::new();
    for &i in order.iter().take(limit) {
        let r = &plan.rows[i];
        let (path, mut lossy) = core::lossy_os(r.rel.as_os_str());
        let result = match (st[i].result.as_deref(), laid[i].ask) {
            (_, Ask::Skip) => "skipped",
            (Some("done"), _) => "done",
            (Some("not_done"), _) => "not_done",
            _ => "left",
        };
        let mut v = vec![("path", J::Str(path)), ("action", J::from(r.action.as_str())), ("kind", J::from(if r.dir { "folder" } else if r.link { "link" } else { "file" })), ("result", J::from(result))];
        if r.action == "keep_both" {
            let (t, l) = core::lossy_os(laid[i].tname.as_os_str());
            lossy |= l;
            v.push(("to", J::Str(t)));
        }
        match (result, st[i].reason.as_deref()) {
            ("not_done", Some(reason)) => v.push(("reason", J::from(reason))),
            // A done row's note: its extended attributes not carried over, or a move's original kept
            // (and why).
            ("done", Some(note)) => v.push(("note", J::from(note))),
            _ => {}
        }
        if result == "done" && r.action != "skip" && !r.dir && plan_is_move(plan) {
            v.push(("source_deleted", J::from(st[i].source_gone)));
        }
        if lossy {
            v.push(("lossy", J::from(true)));
        }
        out.push(J::obj(v));
    }
    (out, total)
}

fn plan_is_move(p: &PlanFile) -> bool {
    p.mode == "move"
}

/// A run's summary from its numbers: what was changed first, then what was not.
fn run_summary(h: &Head, c: &Counts, halted: Option<Halt>) -> String {
    use crate::format::{bytes as b, count};
    let verb = if h.mode == "move" { "moved" } else { "copied" };
    let mut s = String::new();
    match halted {
        Some(Halt::Time) => s.push_str("The run stopped at its time limit. "),
        Some(Halt::Stop) => s.push_str("The run was stopped. "),
        None => {}
    }
    let files = c.copied + c.replaced;
    let rows = |n: u64| crate::format::plural(n, "row", "rows");
    s.push_str(&format!("{} {verb} ({})", crate::format::files(files), b(c.bytes)));
    if c.replaced > 0 {
        s.push_str(&format!(", {} of them over a file that was there", count(c.replaced)));
    }
    if c.made > 0 {
        s.push_str(&format!(", {} made", crate::format::plural(c.made, "folder", "folders")));
    }
    if h.mode == "move" && c.source_kept > 0 {
        s.push_str(&format!("; {} kept (their copies are in place)", crate::format::plural(c.source_kept, "original", "originals")));
    }
    s.push('.');
    if c.not_done > 0 {
        s.push_str(&format!(" {} not done ({} changed since the plan).", rows(c.not_done), count(c.changed)));
    }
    if c.left > 0 {
        s.push_str(&format!(" {} still to do: resume {} carries on.", rows(c.left), h.id));
    }
    s
}

fn result_doc(h: &Head, plan: &PlanFile, laid: &[Laid], st: &[RowState], limit: usize, halted: Option<Halt>, cleaned: (u64, u64, u64)) -> (J, Option<Failure>) {
    let c = counts(plan, laid, st);
    let (items, total) = rows_j(plan, laid, st, limit);
    let undo = undo_why(&plan.mode, &plan.if_exists, &h.state);
    let result = J::result(
        run_summary(h, &c, halted),
        vec![
            ("run", J::from(h.id.as_str())),
            ("plan", J::from(h.plan.as_str())),
            ("state", J::from(h.state.as_str())),
            ("mode", J::from(h.mode.as_str())),
            ("verify", J::from(h.verify)),
            ("dest", comp::path_j(&crate::paths::short(&h.dest))),
            ("counts", counts_j(&c)),
            ("bytes", obj! { "written": c.bytes, "to_write": h.to_write }),
            ("temps_removed", J::from(cleaned.0)),
            ("temps_left", J::from(cleaned.1)),
            ("temps_unlisted", J::from(cleaned.2)),
            ("items", J::Arr(items)),
            ("items_total", J::from(total as u64)),
            ("more", J::from(total > limit)),
            ("undo", if undo.is_none() && c.copied + c.made > 0 { J::from(h.id.as_str()) } else { J::Null }),
            ("undo_why", J::from(undo)),
        ],
    );
    let error = if let Some(hl) = halted {
        Some(Failure::new("partial", "The run stopped before its rows were done; what was done is in result, and resume carries on with the rest.").with_state(if hl == Halt::Time { "time_limit" } else { "stopped" }))
    } else if c.not_done > 0 {
        Some(Failure::new("partial", "Some rows were not done (result.items says which and why); the rest was done.").with_state("rows_not_done"))
    } else {
        None
    };
    (result, error)
}

// ---------- apply, resume ----------

/// What `apply` and `resume` are asked.
pub struct Want {
    pub verify: bool,
    pub limit: usize,
    pub retry: bool,
    /// `--move` given on apply's (or resume's) own line: a move plan is carried out only when the
    /// caller says the move again (COPYW-N-4).
    pub mv: bool,
}

/// The plan of this id read from the plans folder held as itself: format 2, this app, at most 30
/// days old; its rows laid out.
fn load_plan(svc: &Services, id: &str) -> Result<(PlanFile, Vec<Laid>, OwnFolder), Failure> {
    let p = plans(svc).map_err(|f| if f.code == "not_found" { Failure::new("not_found", "There is no such plan (plan saves them; they are kept 30 days).").with_value(OsStr::new(id)) } else { f })?;
    let bytes = p.read_capped(&format!("{id}.json"), PLAN_CAP).map_err(|e| match e {
        guard::ReadRefusal::Missing => Failure::new("not_found", "There is no such plan (plan saves them; they are kept 30 days).").with_value(OsStr::new(id)),
        guard::ReadRefusal::TooBig => Failure::new("io", "The plan file is larger than VibeCopy reads.").with_state("damaged"),
        guard::ReadRefusal::Io(e) => Failure::new("io", "The plan file could not be read.").with_detail(core::os_words(&e)),
        other => Failure::refused("The plan file is not a regular file VibeCopy made, so it was not read.", other.word()),
    })?;
    let plan: PlanFile = serde_json::from_slice(&bytes).map_err(|e| Failure::new("io", "The plan file is damaged.").with_state("damaged").with_detail(e.to_string()))?;
    if plan.app != comp::APP_NAME || plan.id != id || !matches!(plan.mode.as_str(), "copy" | "move") || plan.sources.len() != plan.source_ids.len() || plan.sources.is_empty() {
        return Err(Failure::new("io", "The plan file is damaged.").with_state("damaged"));
    }
    if plan.format != comp::PLAN_FORMAT {
        return Err(Failure::refused("This plan was made by an earlier version, which bound less than apply needs; make a new plan.", "old_plan"));
    }
    let made: i64 = id[..15].parse().unwrap_or(0);
    if made != plan.made || (svc.now_ms)() - made > PLAN_DAYS_MS {
        return Err(Failure::refused("This plan is older than 30 days; make a new plan.", "expired"));
    }
    match plan.digest.as_deref() {
        None => return Err(Failure::refused("This plan was made by an earlier version, which bound less than apply needs; make a new plan.", "old_plan")),
        Some(d) if d != plan_digest(&plan) => return Err(Failure::refused("The plan file was changed after plan saved it (its digest no longer fits), so nothing was done; make a new plan.", "plan_damaged")),
        Some(_) => {}
    }
    let laid = lay_out(&plan).map_err(|why| Failure::new("io", "The plan file is damaged.").with_state("damaged").with_detail(why))?;
    Ok((plan, laid, p))
}

/// The mode the caller states on apply's or resume's own line must be the plan's: a move only with
/// `--move` given again, a copy never with it (COPYW-N-4: a plan edited from copy to move is refused).
fn same_mode(plan: &PlanFile, a: &Want) -> Result<(), Failure> {
    match (plan.mode.as_str(), a.mv) {
        ("move", false) => Err(Failure::refused("This plan moves files (its originals are deleted): say so again with --move on this command line, so nothing was done.", "mode_mismatch")),
        ("copy", true) => Err(Failure::refused("This plan copies; --move was given, so nothing was done.", "mode_mismatch")),
        _ => Ok(()),
    }
}

/// What each conflict row's action must be, re-derived from the plan's own facts (the rule, the
/// source's size and time, the file that was there) by the engine's `conflict::decide`; a row with
/// no file there is a copy (or a twin kept beside); a skip only for a link or VibeCopy's own
/// folders, or by the rule; a replace only under `overwrite`/`overwrite-older`. A plan whose rows
/// say otherwise was edited (`plan_damaged`). A source row inside VibeCopy's own folders must be
/// skipped (`own`, COPYW-N-9).
fn rows_rederived(plan: &PlanFile, own: &[PathBuf]) -> Result<(), Failure> {
    use crate::conflict::{Action, Meta};
    let policy = comp::policy_of(&plan.if_exists);
    let damaged = |k: usize, why: &str| Failure::refused("A row of the plan is not what plan decided for it (the plan file was edited), so nothing was done; make a new plan.", "plan_damaged").with_detail(format!("row {k}: {why}"));
    for (k, r) in plan.rows.iter().enumerate() {
        let note = r.note.as_deref();
        let src = plan.sources.get(r.source).map(|root| {
            let below: PathBuf = r.rel.components().skip(1).collect();
            if below.as_os_str().is_empty() { root.clone() } else { root.join(below) }
        });
        let in_own = src.as_ref().is_some_and(|s| own.iter().any(|o| crate::paths::within(&crate::paths::long(s), o)));
        if in_own && !(r.action == "skip" && note == Some("own_folder")) {
            return Err(damaged(k, "a source inside VibeCopy's own folders is not skipped"));
        }
        let ok = match (r.action.as_str(), r.dir, r.there.as_ref()) {
            ("skip", _, _) if r.link || matches!(note, Some("own_folder")) => true,
            ("make" | "merge", true, None) => r.action == "make" || r.there_id.is_some(),
            ("keep_both", true, None) => note == Some("same_file"),
            ("unreadable" | "blocked" | "unknown" | "not_checked", _, _) => true,
            ("copy", false, None) => true,
            ("keep_both", false, None) => note == Some("twin"),
            (_, false, Some(_)) if matches!(note, Some("same_file" | "twin")) => r.action == "keep_both",
            (a, false, Some(there)) => {
                let want = match crate::conflict::decide(policy, None, Meta { size: r.size, mtime: r.mtime }, *there) {
                    Action::Ask => "ask",
                    Action::Skip(_) => "skip",
                    Action::Overwrite => "replace",
                    Action::KeepBoth => "keep_both",
                };
                a == want && (a != "replace" || (matches!(plan.if_exists.as_str(), "overwrite" | "overwrite-older") && r.there_id.is_some()))
            }
            _ => false,
        };
        if !ok {
            return Err(damaged(k, &format!("action {} is not what the rule decides", r.action)));
        }
    }
    Ok(())
}



/// A plan's rows judged as apply takes them: an `ask` row is the person's question (needs_window);
/// rows that cannot be applied, or a plan that says it is not ready, are not_ready.
fn appliable(plan: &PlanFile, own: &[PathBuf]) -> Result<(), Failure> {
    rows_rederived(plan, own)?;
    if plan.rows.iter().any(|r| r.action == "ask") || plan.if_exists == "ask" && plan.refusals.iter().any(|r| r == "conflicts") {
        return Err(Failure::refused("The plan leaves files already at the destination to a person's answer (--if-exists ask); that question is VibeCopy's window's, so nothing was done. Make a new plan with a rule.", "needs_window"));
    }
    let stuck = plan.rows.iter().any(|r| matches!(r.action.as_str(), "blocked" | "unknown" | "not_checked") || (r.action == "unreadable" && r.dir));
    if stuck || !plan.ready {
        let items = plan.refusals.iter().filter(|w| w.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')).map(|w| J::from(w.as_str())).collect();
        return Err(Failure::refused("The plan is not ready (its refusals say why), so nothing was done.", "not_ready").with_items(items));
    }
    Ok(())
}

/// `start apply`'s look before a copy starts (the copy proves everything again): the plan read,
/// appliable, not applied already.
pub fn precheck_apply(svc: &Services, plan_id: &str, mv: bool) -> Result<(), Failure> {
    let (plan, _, p) = load_plan(svc, plan_id)?;
    same_mode(&plan, &Want { verify: false, limit: 0, retry: false, mv })?;
    appliable(&plan, &comp::own_long(svc))?;
    if p.read_capped(&format!("{plan_id}.applied"), 4096).is_ok() {
        return Err(Failure::refused("This plan was applied already: a plan is applied once (resume or history follow its run). Make a new plan.", "done"));
    }
    Ok(())
}

/// `start resume`'s look: the run (by its id, or the plan's mark) there, resumable, not worked on
/// now; its id and its plan's.
pub fn precheck_resume(svc: &Services, which: &str) -> Result<(String, String), Failure> {
    let id = if comp::is_plan_id(which) { run_of_plan(svc, which)? } else { which.to_string() };
    let c = copies(svc, false).map_err(|f| if f.code == "not_found" { Failure::new("not_found", "There is no such copy run (history lists them).").with_value(OsStr::new(which)) } else { f })?;
    let head = read_head(&c, &id)?;
    if live(&c, &id) {
        return Err(Failure::new("busy", "Another VibeCopy command is working on this run right now, so nothing was done.").with_state("running"));
    }
    match head.state.as_str() {
        "running" | "paused" | "partial" => Ok((id, head.plan)),
        "done" => Err(Failure::refused("That run is done: nothing is left to do.", "done")),
        s => Err(Failure::refused("That run was discarded or undone, so it is not resumed.", if s == "discarded" { "discarded" } else { "undone" })),
    }
}

/// A fresh run id in the copies folder (the run module's form).
fn new_run_id(c: &OwnFolder, stamp: &str) -> String {
    let taken: std::collections::HashSet<String> = c.list(100_000).map(|l| l.entries.into_iter().filter_map(|e| e.name.into_string().ok()).collect()).unwrap_or_default();
    let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    (0..0x1_0000u32).map(|k| format!("{stamp}-{:04x}", seed.wrapping_add(k.wrapping_mul(40_503)) & 0xffff)).find(|id| !taken.iter().any(|n| n.starts_with(id.as_str()))).unwrap_or_else(|| format!("{stamp}-0000"))
}

/// The local time now as `YYYYMMDD-HHMMSS`.
pub fn stamp_now() -> String {
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    // SAFETY: plain data, filled by the call.
    let mut t = unsafe { std::mem::zeroed() };
    // SAFETY: an out-pointer to a SYSTEMTIME.
    unsafe { GetLocalTime(&mut t) };
    let t: windows_sys::Win32::Foundation::SYSTEMTIME = t;
    format!("{:04}{:02}{:02}-{:02}{:02}{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond)
}

fn me() -> Owner {
    // SAFETY: a plain query of this process's id.
    let pid = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() };
    Owner { pid, started: core::process_started(pid).unwrap_or(0) }
}

/// The destination folders the run writes into, by identity: the destination and every folder of
/// the plan it merges into.
fn dest_ids(plan: &PlanFile) -> Vec<(u64, [u8; 16])> {
    let mut v: Vec<(u64, [u8; 16])> = plan.dest_id.as_deref().and_then(parse_id).into_iter().collect();
    v.extend(plan.rows.iter().filter(|r| r.dir && r.action == "merge").filter_map(|r| r.there_id.as_deref().and_then(parse_id)));
    v
}

/// The bytes still to write: every file row not done yet.
fn still_to_write(plan: &PlanFile, laid: &[Laid], st: &[RowState]) -> u64 {
    laid.iter().enumerate().filter(|(i, l)| !l.dir && matches!(l.ask, Ask::Copy | Ask::Replace | Ask::KeepBoth) && !finished(&st[*i])).map(|(i, _)| plan.rows[i].size).sum()
}

/// `apply <plan id>`: the plan proved again and carried out, under a new run (or the run id a
/// background copy was given).
pub fn apply(svc: &Services, plan_id: &str, run_id: Option<&str>, a: &Want, hooks: Hooks) -> core::Outcome<J> {
    match apply_inner(svc, plan_id, run_id, a, hooks) {
        Ok(o) => o,
        Err(f) => core::Outcome::fail(f),
    }
}

fn apply_inner(svc: &Services, plan_id: &str, run_id: Option<&str>, a: &Want, hooks: Hooks) -> Result<core::Outcome<J>, Failure> {
    let (plan, laid, plans_folder) = load_plan(svc, plan_id)?;
    same_mode(&plan, a)?;
    appliable(&plan, &comp::own_long(svc))?;
    let proven = prove(svc, &plan)?;
    let st = vec![RowState::default(); laid.len()];
    let to_write = still_to_write(&plan, &laid, &st);
    // The free space measured again, on the destination's own volume.
    let w = guard::walk(&proven.dest.checked, PERSON).map_err(|r| walk_refusal("destination", &plan.dest, r))?;
    let free = crate::copy::free_space(w.as_path()).ok();
    drop(w);
    match free {
        Some(f) if f >= to_write => {}
        Some(f) => return Err(Failure::refused("There is not enough free space at the destination for what the plan writes, so nothing was done.", "not_enough_space").with_detail(format!("{f} bytes free, {to_write} to write"))),
        None => return Err(Failure::refused("The free space at the destination cannot be told, so nothing was done.", "space_unknown")),
    }
    // The copies folder made only now, once the plan has passed every check.
    let c = copies(svc, true)?;
    let id = match run_id {
        Some(r) => r.to_string(),
        None => new_run_id(&c, &stamp_now()),
    };
    let run_lock = take_run_lock(&c, &id)?;
    let dest_locks = take_dest_locks(&c, &dest_ids(&plan))?;
    let _locks = Locks { _run: run_lock, _dest: dest_locks };
    if c.read_capped(&format!("{id}.json"), HEAD_CAP).is_ok() {
        return Err(Failure::new("busy", "A run of that id exists already.").with_state("running"));
    }
    // The run's head first (so a kill right after it leaves a run resume finds), then the plan's
    // mark, made no-replace, before the first change: a plan is applied once (COPYW-N-8).
    let mut head = Head {
        app: comp::APP_NAME.into(),
        format: HEAD_FORMAT,
        id: id.clone(),
        plan: plan.id.clone(),
        made: (svc.now_ms)(),
        mode: plan.mode.clone(),
        verify: plan.verify || a.verify,
        if_exists: plan.if_exists.clone(),
        dest: plan.dest.clone(),
        dest_id: plan.dest_id.clone(),
        state: "running".into(),
        owner: Some(me()),
        attempts: 1,
        updated: (svc.now_ms)(),
        counts: counts(&plan, &laid, &st),
        to_write,
        digest: plan.digest.clone().unwrap_or_default(),
    };
    write_head(&c, &head).map_err(|f| Failure { message: "The run's record could not be written, so nothing was copied.".into(), ..f })?;
    dev_pause("after_head_record");
    if let Err(f) = claim_plan(&plans_folder, &plan, &id) {
        // Not this run's plan to apply: its head goes again (it changed nothing).
        let _ = guard::delete_at(c.held(), OsStr::new(&format!("{id}.json")));
        return Err(f);
    }
    dev_pause("after_mark");
    let log = Log::create(&c, &id, 1)?;
    dev_pause("after_head");
    Ok(work(svc, &c, &mut head, &plan, laid, st, &proven, log, a, hooks, Prior::fresh()))
}

/// The plan's mark (`<plan>.applied`), made no-replace, naming this run and the plan's digest: a
/// plan is applied once. A mark already there that names this very run (a resume after a kill
/// between the head and the mark wrote it) is fine; one naming another run is `done`.
fn claim_plan(plans_folder: &OwnFolder, plan: &PlanFile, run: &str) -> Result<(), Failure> {
    let name = format!("{}.applied", plan.id);
    let mark = serde_json::to_vec(&serde_json::json!({ "run": run, "digest": plan.digest })).unwrap_or_default();
    match plans_folder.write(&name, &mark, false) {
        Ok(()) => Ok(()),
        Err(guard::AtError::Exists) => {
            let v = plans_folder.read_capped(&name, 4096).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
            let by = v.as_ref().and_then(|v| v.get("run").and_then(|r| r.as_str()).filter(|r| is_run_id(r)).map(String::from));
            let digest = v.as_ref().and_then(|v| v.get("digest").and_then(|d| d.as_str()).map(String::from));
            if by.as_deref() == Some(run) {
                if digest != plan.digest {
                    return Err(Failure::refused("The plan's mark names another digest than the plan (one of them was edited), so nothing was done.", "plan_damaged"));
                }
                return Ok(());
            }
            let f = Failure::refused("This plan was applied already: a plan is applied once (resume or history follow its run). Make a new plan.", "done");
            Err(match by {
                Some(r) => f.with_detail(r),
                None => f,
            })
        }
        Err(e) => Err(Failure::new("io", "The plan's mark could not be written, so nothing was changed.").with_detail(at_words(&e))),
    }
}

/// The run's head must say what its plan says (plan id, mode, rule, destination and its identity,
/// digest); else the run's record was edited or belongs to another plan (`run_damaged`, nothing
/// done).
fn same_run(head: &Head, plan: &PlanFile) -> Result<(), Failure> {
    let same = head.plan == plan.id && head.mode == plan.mode && head.if_exists == plan.if_exists && head.dest == plan.dest && head.dest_id == plan.dest_id && Some(&head.digest) == plan.digest.as_ref() && (head.verify || !plan.verify);
    if same { Ok(()) } else { Err(Failure::refused("The run's record does not say what its plan says (one of them was edited), so nothing was done.", "run_damaged")) }
}

/// What the journal held before this attempt: every temporary name it gave, how many of its lines
/// were refused, and whether the folders are swept for unlisted temporary files.
pub(crate) struct Prior {
    named: HashSet<String>,
    refused: u64,
    sweep: bool,
}

impl Prior {
    fn fresh() -> Prior {
        Prior { named: HashSet::new(), refused: 0, sweep: false }
    }

    fn of(evs: &[Ev], refused: u64) -> Prior {
        let named = evs.iter().filter_map(|e| if let Ev::Temp { name, .. } | Ev::Made { name, .. } | Ev::Gone { name, .. } = e { Some(name.clone()) } else { None }).collect();
        Prior { named, refused, sweep: true }
    }
}

/// `resume <run id or plan id>`: the run's leftovers removed, its rows not done yet done now
/// (`--retry-failed`: also the rows that failed for a reason that may pass).
pub fn resume(svc: &Services, which: &str, a: &Want, hooks: Hooks) -> core::Outcome<J> {
    match resume_inner(svc, which, a, hooks) {
        Ok(o) => o,
        Err(f) => core::Outcome::fail(f),
    }
}

/// The run a plan's mark names.
fn run_of_plan(svc: &Services, plan_id: &str) -> Result<String, Failure> {
    let p = plans(svc)?;
    let b = p.read_capped(&format!("{plan_id}.applied"), 4096).map_err(|_| Failure::new("not_found", "That plan has not been applied, so there is no run to resume.").with_value(OsStr::new(plan_id)))?;
    serde_json::from_slice::<serde_json::Value>(&b).ok().and_then(|v| v.get("run").and_then(|r| r.as_str()).filter(|r| is_run_id(r)).map(String::from)).ok_or_else(|| Failure::new("io", "The plan's mark is damaged.").with_state("damaged"))
}

fn resume_inner(svc: &Services, which: &str, a: &Want, hooks: Hooks) -> Result<core::Outcome<J>, Failure> {
    let id = if comp::is_plan_id(which) { run_of_plan(svc, which)? } else { which.to_string() };
    let c = copies(svc, false).map_err(|f| if f.code == "not_found" { Failure::new("not_found", "There is no such copy run (history lists them).").with_value(OsStr::new(which)) } else { f })?;
    let run_lock = take_run_lock(&c, &id)?;
    let mut head = read_head(&c, &id)?;
    match head.state.as_str() {
        "done" => return Err(Failure::refused("That run is done: nothing is left to do.", "done")),
        "discarded" | "undone" | "partly_undone" => return Err(Failure::refused("That run was discarded or undone, so it is not resumed.", if head.state == "discarded" { "discarded" } else { "undone" })),
        "partial" if !a.retry => return Err(Failure::refused("That run ended with rows not done and nothing left to do; --retry-failed tries those again.", "partial")),
        _ => {}
    }
    let (plan, laid, plans_folder) = load_plan(svc, &head.plan).map_err(|f| if f.code == "not_found" || f.state == Some("expired") { Failure::refused("The run's plan is gone or older than 30 days, so the run cannot be resumed (discard ends it).", "plan_gone") } else { f })?;
    same_run(&head, &plan)?;
    same_mode(&plan, a)?;
    appliable(&plan, &comp::own_long(svc))?;
    let proven = prove(svc, &plan)?;
    let dest_locks = take_dest_locks(&c, &dest_ids(&plan))?;
    let _locks = Locks { _run: run_lock, _dest: dest_locks };
    // The plan's mark names this run (a kill between the head and the mark left none: made now).
    claim_plan(&plans_folder, &plan, &id)?;
    let (evs, refused) = read_journal(&c, &id)?;
    let st = rebuild(laid.len(), &evs);
    let prior = Prior::of(&evs, refused);
    head.attempts += 1;
    head.state = "running".into();
    head.owner = Some(me());
    head.updated = (svc.now_ms)();
    head.verify = head.verify || a.verify;
    write_head(&c, &head)?;
    let log = Log::create(&c, &id, head.attempts)?;
    dev_pause("after_resume_head");
    Ok(work(svc, &c, &mut head, &plan, laid, st, &proven, log, a, hooks, prior))
}

/// The rows worked through, then the head written with how it ended, and the result.
#[allow(clippy::too_many_arguments)]
fn work(svc: &Services, c: &OwnFolder, head: &mut Head, plan: &PlanFile, laid: Vec<Laid>, st: Vec<RowState>, proven: &Proven, log: Log, a: &Want, hooks: Hooks, prior: Prior) -> core::Outcome<J> {
    let total_rows = laid.len() as u64;
    let bytes_done = st.iter().zip(&laid).enumerate().filter(|(_, (s, l))| s.result.as_deref() == Some("done") && !l.dir && matches!(l.ask, Ask::Copy | Ask::Replace | Ask::KeepBoth)).map(|(i, _)| plan.rows[i].size).sum::<u64>();
    let bytes_total = still_to_write(plan, &laid, &st) + bytes_done;
    let rows_done = st.iter().filter(|s| finished(s)).count() as u64;
    let mut w = Work {
        plan,
        laid,
        st,
        proven,
        run: head.id.clone(),
        verify: head.verify,
        log,
        hooks,
        dfold: None,
        sfold: None,
        halted: None,
        cleaned: 0,
        cleaned_left: prior.refused,
        unlisted: 0,
        named: prior.named,
        sweep: prior.sweep,
        since_ms: head.made,
        progress: Progress { rows_done, rows_total: total_rows, bytes_done, bytes_total, current: None },
    };
    w.tell(None);
    let fatal = w.run_rows(a.retry).err();
    w.let_go();
    let c2 = counts(plan, &w.laid, &w.st);
    head.counts = c2.clone();
    head.owner = None;
    head.updated = (svc.now_ms)();
    head.state = if w.halted.is_some() || fatal.is_some() || c2.left > 0 {
        "paused".into()
    } else if c2.not_done > 0 {
        "partial".into()
    } else {
        "done".into()
    };
    let saved = write_head(c, head);
    let (result, mut error) = result_doc(head, plan, &w.laid, &w.st, a.limit, w.halted, (w.cleaned, w.cleaned_left, w.unlisted));
    if let Some(Fatal(f)) = fatal {
        error = Some(Failure { code: if c2.done > 0 { "partial" } else { f.code }, ..f });
    }
    if let Err(f) = saved {
        error.get_or_insert(f);
    }
    (w.hooks.progress)(&Progress { current: None, ..w.progress.clone() });
    core::Outcome { result: Some(result), error }
}

// ---------- discard, undo ----------

/// A run's leftovers removed (temporary files only), every row put down as it stands.
/// The rows laid out, their states, and the temporary files removed and left.
type Cleaned = (Vec<Laid>, Vec<RowState>, (u64, u64, u64));

#[allow(clippy::too_many_arguments)]
fn clean_only(c: &OwnFolder, head: &Head, plan: &PlanFile, laid: Vec<Laid>, st: Vec<RowState>, proven: &Proven, attempt: u32, prior: Prior) -> Result<Cleaned, Failure> {
    let log = Log::create(c, &head.id, attempt)?;
    let halt = || None;
    let mut sink = |_: &Progress| {};
    let mut w = Work {
        plan,
        laid,
        st,
        proven,
        run: head.id.clone(),
        verify: head.verify,
        log,
        hooks: Hooks { halt: &halt, progress: &mut sink },
        dfold: None,
        sfold: None,
        halted: None,
        cleaned: 0,
        cleaned_left: prior.refused,
        unlisted: 0,
        named: prior.named,
        sweep: prior.sweep,
        since_ms: head.made,
        progress: Progress::default(),
    };
    for i in 0..w.laid.len() {
        if w.st[i].temp.is_some() {
            w.clean_temp(i).map_err(|Fatal(f)| f)?;
        }
    }
    w.sweep_unlisted().map_err(|Fatal(f)| f)?;
    w.let_go();
    Ok((w.laid, w.st, (w.cleaned, w.cleaned_left, w.unlisted)))
}

/// The run read for discard or undo: its lock taken, head, plan (to know the rows), journal, and
/// the destination proved again (the sources are not needed).
#[allow(clippy::type_complexity)]
fn open_run(svc: &Services, id: &str) -> Result<(OwnFolder, guard::Lock, Head, PlanFile, Vec<Laid>, Vec<RowState>, Proven, Prior), Failure> {
    let c = copies(svc, false).map_err(|f| if f.code == "not_found" { Failure::new("not_found", "There is no such copy run (history lists them).").with_value(OsStr::new(id)) } else { f })?;
    let lock = take_run_lock(&c, id)?;
    let head = read_head(&c, id)?;
    let (plan, laid, _p) = load_plan(svc, &head.plan).map_err(|f| if f.code == "not_found" || f.state == Some("expired") { Failure::refused("The run's plan is gone or older than 30 days, so what the run made can no longer be told row by row.", "plan_gone") } else { f })?;
    same_run(&head, &plan)?;
    let (evs, refused) = read_journal(&c, id)?;
    let st = rebuild(laid.len(), &evs);
    let prior = Prior::of(&evs, refused);
    // The destination alone, judged and walked again by identity.
    let places = SessionPlaces(svc);
    let judge = Judge { places: &places, cwd: &svc.cwd, look: &svc.look, probe: &*svc.probe };
    let dest = match judge.judge(&plan.dest) {
        Ok((c, What::Folder)) => c,
        Ok(_) | Err(Refused::Missing) => return Err(Failure::new("changed", "The destination folder is no longer there, so nothing was done.").with_state("gone").with_path(&plan.dest)),
        Err(r) => return Err(comp::refused("destination", &plan.dest, r)),
    };
    let w = guard::walk(&dest, PERSON).map_err(|r| walk_refusal("destination", &plan.dest, r))?;
    let now = w.folder().and_then(|h| identity(h.as_raw_handle() as HANDLE));
    let want = plan.dest_id.as_deref().and_then(parse_id);
    if want.is_none() || now != want {
        return Err(Failure::new("changed", "The destination folder is not the folder the run copied into, so nothing was done.").with_state("dest_changed").with_path(&plan.dest));
    }
    drop(w);
    let proven = Proven { dest: Root { checked: dest, id: want, what: What::Folder }, sources: Vec::new() };
    Ok((c, lock, head, plan, laid, st, proven, prior))
}

/// `discard <run id>`: a paused, interrupted or partial run ended for good: its temporary files
/// removed, what was copied whole kept.
pub fn discard(svc: &Services, id: &str) -> core::Outcome<J> {
    let r = (|| -> Result<J, Failure> {
        let (c, _lock, mut head, plan, laid, st, proven, prior) = open_run(svc, id)?;
        match head.state.as_str() {
            "running" | "paused" | "partial" => {}
            "done" => return Err(Failure::refused("That run is done: there is nothing to discard (undo takes a copy run back).", "done")),
            _ => return Err(Failure::refused("That run was discarded or undone already.", if head.state == "discarded" { "discarded" } else { "undone" })),
        }
        let attempt = head.attempts + 1;
        let (laid, st, cleaned) = clean_only(&c, &head, &plan, laid, st, &proven, attempt, prior)?;
        head.attempts = attempt;
        head.state = "discarded".into();
        head.owner = None;
        head.counts = counts(&plan, &laid, &st);
        head.updated = (svc.now_ms)();
        write_head(&c, &head)?;
        let summary = format!("Run {} is discarded: {} temporary files removed{}; what it copied stays.", head.id, cleaned.0, if cleaned.1 > 0 { format!(", {} left (not provably its own)", cleaned.1) } else { String::new() });
        Ok(J::result(summary, vec![("run", J::from(head.id.as_str())), ("state", J::from("discarded")), ("temps_removed", J::from(cleaned.0)), ("temps_left", J::from(cleaned.1)), ("temps_unlisted", J::from(cleaned.2)), ("counts", counts_j(&head.counts))]))
    })();
    match r {
        Ok(j) => core::Outcome::ok(j),
        Err(f) => core::Outcome::fail(f),
    }
}

/// `undo <run id>`: every file this run made (its journal's placed lines, not a replace) removed
/// when it is still exactly as made (identity, size, time), then every folder it made when empty
/// and still that folder; nothing else.
pub fn undo(svc: &Services, id: &str, limit: usize) -> core::Outcome<J> {
    let r = (|| -> Result<(J, Option<Failure>), Failure> {
        let (c, _lock, mut head, plan, laid, st, proven, prior) = open_run(svc, id)?;
        // Every rule from the PLAN (re-loaded, digest-checked, the head compared with it).
        if let Some(why) = undo_why(&plan.mode, &plan.if_exists, &head.state) {
            let msg = match why {
                "move_run" => "That run moved files: the way back is a move (plan it), so nothing was undone.",
                "overwrite_rule" => "That run's plan could replace files, and a replaced file is gone, so the command line does not undo it.",
                _ => "That run was undone already.",
            };
            return Err(Failure::refused(msg, why));
        }
        let dest_locks = take_dest_locks(&c, &dest_ids(&plan))?;
        let attempt = head.attempts + 1;
        let (laid, mut st, cleaned) = clean_only(&c, &head, &plan, laid, st, &proven, attempt + 1, prior)?;
        let mut log = Log::create(&c, &head.id, attempt)?;
        let mut removed = 0u64;
        let mut folders_removed = 0u64;
        let mut left: Vec<J> = Vec::new();
        let mut left_total = 0usize;
        let mut note = |left: &mut Vec<J>, i: usize, why: &str| {
            left_total += 1;
            if left.len() < limit {
                let (p, lossy) = core::lossy_os(plan.rows[i].rel.as_os_str());
                let mut v = vec![("path", J::Str(p)), ("why", J::from(why))];
                if lossy {
                    v.push(("lossy", J::from(true)));
                }
                left.push(J::obj(v));
            }
        };
        let mut fold: Option<(PathBuf, FolderH)> = None;
        // Files first, newest first.
        for i in (0..laid.len()).rev() {
            let Some(PlacedRec { id: pid, size, mtime, replaced, .. }) = st[i].placed.clone() else { continue };
            if replaced || st[i].undone.as_deref() == Some("removed") || laid[i].dir {
                continue;
            }
            // Only a row the PLAN says had nothing there (a copy, a file kept beside), and only the
            // very file this run made for that row: the placed identity one of the row's own
            // "made" identities (COPYW-N-2). Anything else is never touched.
            if !matches!(laid[i].ask, Ask::Copy | Ask::KeepBoth) || !matches!(plan.rows[i].action.as_str(), "copy" | "keep_both") || !st[i].made_ids.contains(&pid) {
                continue;
            }
            let rel = laid[i].tdir.clone();
            if fold.as_ref().is_none_or(|(p, _)| *p != rel) {
                fold = None;
                match proven.dest.open(&rel) {
                    Ok(h) => fold = Some((rel.clone(), h)),
                    Err(Open::Root(w)) => return Err(root_failure(w)),
                    Err(_) => {
                        note(&mut left, i, "folder_gone");
                        continue;
                    }
                }
            }
            let folder = fold.as_ref().map_or(std::ptr::null_mut(), |(_, h)| h.raw());
            let why = match nt_open(folder, &units(&laid[i].tname), DELETE | READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS) {
                Err(ST_NAME_NOT_FOUND) => Some("gone"),
                Err(ST_SHARING) => Some("in_use"),
                Err(_) => Some("cannot_open"),
                Ok(h) => match info(raw(&h)) {
                    Ok(x) if !x.is_link() && x.attrs & A_REPARSE == 0 && x.id.map(comp::id_text).as_deref() == Some(pid.as_str()) && x.size == size && x.mtime == mtime && x.links == 1 => {
                        if delete_by(raw(&h)).is_ok() {
                            None
                        } else {
                            Some("cannot_delete")
                        }
                    }
                    Ok(_) => Some("changed_since"),
                    Err(_) => Some("cannot_open"),
                },
            };
            match why {
                None => {
                    removed += 1;
                    let _ = log.put(&Ev::Undone { row: i as u32, result: "removed".into() });
                    st[i].undone = Some("removed".into());
                }
                Some(w) => {
                    let _ = log.put(&Ev::Undone { row: i as u32, result: w.into() });
                    note(&mut left, i, w);
                }
            }
        }
        fold = None;
        // Then the folders it made, deepest first, only empty and only that folder.
        for i in (0..laid.len()).rev() {
            let Some(did) = st[i].dir.clone() else { continue };
            // Only a folder the plan makes (never one it merges into).
            if st[i].undone.as_deref() == Some("removed") || laid[i].ask != Ask::Make || !laid[i].dir {
                continue;
            }
            let gone = match proven.dest.open(&laid[i].tdir) {
                Ok(h) => drop_empty_folder(h.raw(), &laid[i].tname, parse_id(&did)),
                Err(Open::Root(w)) => return Err(root_failure(w)),
                Err(_) => false,
            };
            if gone {
                folders_removed += 1;
                let _ = log.put(&Ev::Undone { row: i as u32, result: "removed".into() });
            } else {
                let _ = log.put(&Ev::Undone { row: i as u32, result: "kept".into() });
                note(&mut left, i, "not_empty_or_changed");
            }
        }
        drop(fold);
        drop(dest_locks);
        head.attempts = attempt + 1;
        head.state = if left_total == 0 { "undone".into() } else { "partly_undone".into() };
        head.owner = None;
        head.updated = (svc.now_ms)();
        write_head(&c, &head)?;
        let summary = format!("Run {}: {} files and {} folders it made were removed{}.", head.id, removed, folders_removed, if left_total > 0 { format!("; {left_total} left as they are (left_alone says why)") } else { String::new() });
        let j = J::result(
            summary,
            vec![
                ("run", J::from(head.id.as_str())),
                ("state", J::from(head.state.as_str())),
                ("removed", J::from(removed)),
                ("folders_removed", J::from(folders_removed)),
                ("temps_removed", J::from(cleaned.0)),
                ("left_alone", J::Arr(left)),
                ("left_alone_total", J::from(left_total as u64)),
                ("more", J::from(left_total > limit)),
            ],
        );
        let err = (left_total > 0 && removed + folders_removed > 0).then(|| Failure::new("partial", "Some of what the run made was left as it is (left_alone says why); the rest was removed.").with_state("left_alone"));
        let err = err.or_else(|| (left_total > 0 && removed + folders_removed == 0).then(|| Failure::new("changed", "Nothing the run made could be removed as it is now (left_alone says why).").with_state("left_alone")));
        Ok((j, err))
    })();
    match r {
        Ok((j, e)) => core::Outcome { result: Some(j), error: e },
        Err(f) => core::Outcome::fail(f),
    }
}

// ---------- history ----------

/// A run's state as `history` tells it: `running` with no process holding its lock is
/// `interrupted` (its process was killed or the PC went off).
pub(crate) fn told_state(c: &OwnFolder, h: &Head) -> &'static str {
    let s = RUN_STATES.iter().copied().find(|s| *s == h.state).unwrap_or("interrupted");
    if s == "running" && !live(c, &h.id) { "interrupted" } else { s }
}

fn head_j(c: &OwnFolder, h: &Head) -> J {
    let state = told_state(c, h);
    let why = undo_why(&h.mode, &h.if_exists, &h.state);
    let can_undo = why.is_none() && h.counts.copied + h.counts.made > 0 && state != "running";
    obj! {
        "id": h.id.as_str(), "plan": h.plan.as_str(), "made": core::rfc3339(h.made / 1000), "state": state, "mode": h.mode.as_str(),
        "verify": h.verify, "if_exists": h.if_exists.as_str(), "dest": comp::path_j(&crate::paths::short(&h.dest)),
        "counts": counts_j(&h.counts), "can_undo": can_undo, "undo_why": why,
    }
}

/// `history [<run id>]`: the companion's copy runs, newest first; with an id, that run and its
/// rows as its journal tells them.
pub fn history(svc: &Services, id: Option<&str>, limit: usize) -> core::Outcome<J> {
    let r = (|| -> Result<J, Failure> {
        let c = match copies(svc, false) {
            Ok(c) => c,
            Err(f) if f.code == "not_found" && id.is_none() => return Ok(J::result("The command line has made no copy runs yet.", vec![("runs", J::Arr(Vec::new())), ("runs_total", J::from(0u64)), ("more", J::from(false))])),
            Err(f) => return Err(f),
        };
        if let Some(id) = id {
            let h = read_head(&c, id)?;
            let (evs, _) = read_journal(&c, id)?;
            let (rows, total) = match load_plan(svc, &h.plan) {
                Ok((plan, laid, _)) => {
                    let st = rebuild(laid.len(), &evs);
                    let (v, t) = rows_j(&plan, &laid, &st, limit);
                    (J::Arr(v), t)
                }
                Err(_) => (J::Null, 0),
            };
            let summary = format!("Run {} ({}) is {}.", h.id, h.mode, told_state(&c, &h));
            return Ok(J::result(summary, vec![("run", head_j(&c, &h)), ("items", rows), ("items_total", J::from(total as u64)), ("more", J::from(total > limit))]));
        }
        let l = c.list(100_000).map_err(|e| Failure::new("io", "VibeCopy's copies folder could not be listed.").with_detail(at_words(&e)))?;
        let ids: Vec<String> = l.entries.into_iter().filter(|e| e.is_plain_file()).filter_map(|e| e.name.to_str().and_then(|n| n.strip_suffix(".json")).filter(|n| is_run_id(n)).map(String::from)).collect();
        // Newest first by when each run was made (two runs of one second have ids in no order).
        let mut heads: Vec<Head> = Vec::new();
        let mut skipped = 0u64;
        for id in &ids {
            match read_head(&c, id) {
                Ok(h) => heads.push(h),
                Err(_) => skipped += 1,
            }
        }
        heads.sort_by(|a, b| b.made.cmp(&a.made).then_with(|| b.id.cmp(&a.id)));
        let total = ids.len();
        let runs: Vec<J> = heads.iter().take(limit).map(|h| head_j(&c, h)).collect();
        let summary = match total {
            0 => "The command line has made no copy runs yet.".to_string(),
            n => format!("{} copy runs; the newest {} listed.", n, runs.len()),
        };
        Ok(J::result(summary, vec![("runs", J::Arr(runs)), ("runs_total", J::from(total as u64)), ("skipped", J::from(skipped)), ("more", J::from(total > limit))]))
    })();
    match r {
        Ok(j) => core::Outcome::ok(j),
        Err(f) => core::Outcome::fail(f),
    }
}

/// The copies folder's old records go (heads, journals) once a run has ended, KEEP_DAYS after
/// they were last written; a live run's never (its lock).
pub(crate) fn prune(svc: &Services) {
    if let Ok(c) = copies(svc, false) {
        let ended = |n: &OsStr| {
            let Some(n) = n.to_str() else { return false };
            let Some(id) = n.get(..20).filter(|i| is_run_id(i)) else { return false };
            let rest = &n[20..];
            (rest == ".json" || rest.strip_prefix(".log").is_some_and(|k| k.parse::<u32>().is_ok())) && !live(&c, id) && read_head(&c, id).is_ok_and(|h| matches!(h.state.as_str(), "done" | "discarded" | "undone" | "partly_undone"))
        };
        let _ = c.prune(&ended, Duration::from_secs(KEEP_DAYS * 86_400));
    }
}
