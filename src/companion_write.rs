//! VibeCopy-cli.exe's writer half (contract 2, F19-F23): `apply` (and `start apply`), `resume`,
//! `discard`, `undo` and `history` of the companion's own copy runs. The table, `plan`, `queue` and
//! the background plumbing are `companion.rs`'s; this module carries out a saved plan.
//!
//! THE PLAN BINDS, apply re-proves. A plan file is input: read capped from the app's own plans
//! folder held as itself, by its id only, format 3 only, at most 30 days old, applied once (a mark
//! `<plan>.applied` made no-replace before the first change). Then every source root and the
//! destination are judged again by the plan's own judge (the path rule on the plan's own paths,
//! a share only on a server the plan names or one mapped now; every step looked at as itself) and
//! reached again (`reach`: on this PC's disks the guard's `walk`, junctions onto a local disk
//! judged by their target; on a share or a mapped drive from the share's root by handle, name by
//! name, a link refused), and their identities compared with the plan's (`source_ids`, `dest_id`,
//! `dest_volume`; equal also when the server gives none at both times); the refused combinations
//! (inside a source, a move into the same folder, VibeCopy's own folders, system folders) are
//! judged again on the folders themselves; the free space is measured again. A destination the
//! plan says is missing is made first, folder by folder by handle under its nearest folder that was
//! there (`make_dest`, proved by identity, each in the journal before it is made). Per row, right
//! before it is done: the source file opened as itself must be the plan's file (identity, size,
//! modified time), and the target must be what the plan saw (absent: still absent; a file to
//! replace: the same identity, size and time), else the row is `changed` and nothing is done to
//! it. A row replaces a file only under the plan's own answer for that row (its rule, or its own
//! `--set` answer); a plan with a row still asking is `not_ready`.
//!
//! NEVER THROUGH A LINK, NEVER OUTSIDE. Every folder of the destination tree is reached from the
//! destination folder's handle (the guard's walk, identity compared with the plan's) by relative
//! opens of each name as itself (FILE_OPEN_REPARSE_POINT): a link of any kind met there is
//! `blocked`, never followed. Every folder made, every temporary file, every rename and every
//! delete is relative to a handle held on its folder (`NtCreateFile` with `RootDirectory`,
//! `FileRenameInformation` with `RootDirectory`, the guard's `delete_by_handle` on the file's own
//! handle), never a path again. Names come from the source listing: a reserved device name, a trailing dot or
//! space, a colon, a control character or over 255 characters is `not_done` / `bad_name`, never
//! fixed up. Source files are opened as themselves too (a link is not copied: `changed`; an
//! online-only placeholder only when the plan says `--download-online`, its data then read through a
//! second handle on that same file so its cloud client brings it; an encrypted file is read as this
//! user can read it and written into a temporary file made encrypted for this user, as the window's
//! copy does) and read shared every way, so the person keeps using them. A share works the same way:
//! every open, rename and delete is relative to a folder handle there.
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
//! A MOVE on one drive renames, as the window does (`run::Run::folder`/`copy_file`'s
//! `try_rename`): a folder the destination does not have goes whole, a file goes by itself (over
//! the plan's file to replace, held as a replace is); each source opened as itself on a handle that
//! can rename it and proved the plan's, the rename by handle into the destination folder held open,
//! a "rename started" line in the journal first and a "renamed" line after (a kill between is
//! settled by the target's identity). What cannot be renamed (another drive: ERROR_NOT_SAME_DEVICE;
//! a file in use) is copied. A copy-move is copy, verify (on by default), place, then delete the
//! original: only when the window's own rule says so (`move_::may_delete_source`: copied, placed,
//! size and time equal, hashed alike when verify is on, and the original unchanged since it was
//! read, looked at again on a handle opened for deleting it). An original that cannot go is said
//! (`source_kept`); the copy stays. Emptied source folders are removed only when empty and only when
//! they are the plan's folders by identity.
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
//!
//! IN A SHELL ALREADY ELEVATED (or one that cannot tell) the plan and the run's files are not
//! enough: any unelevated program of the account can write them, and an elevated token writes into
//! Windows, Program Files and every other admin-only folder. So an elevated apply takes only a plan
//! an elevated `plan` bound (its exact bytes' SHA-256 in the administrators-only record,
//! `companion_store`), checked on the very bytes it read and acts on, used up before the first
//! change (`plan_unbound` otherwise: a plan made without admin rights never runs with them); it
//! records the run there (the plan's hash and a key), and every journal line an elevated command
//! writes for that run carries the key's HMAC. An elevated resume, discard or undo needs that
//! record (`no_record`), the plan hashing to it and every whole journal line tagged (`run_damaged`):
//! the journal is read once, verified and used from the same buffer. Unelevated, nothing of this
//! is asked and the store is never touched.

// Core's `Failure` is the error of every step here, handed straight on to the document (core's
// own shape, some 180 bytes): boxing it per call would only move the copy.
#![allow(clippy::result_large_err)]

use crate::cli_core::{self as core, Failure, J};
use crate::cli_guard::{self as guard, Checked, OwnFolder, Protected, Refusal};
use crate::companion::{self as comp, Judge, PlanFile, Refused, Services, TypedPlaces, What};
use crate::companion_store::{self as cs, MacKey, RunRecord};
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
/// The largest plan file read (5 000 000 rows, `--items` at its most, of long paths).
pub const PLAN_CAP: u64 = 2 << 30;
/// The largest run head read.
pub const HEAD_CAP: u64 = 1 << 20;
/// The most journal bytes of one run read (all its attempts together; some 500 bytes a file row).
pub const JOURNAL_CAP: u64 = 4 << 30;
/// Runs `history` lists by default.
pub const HISTORY_LIMIT: usize = 20;
/// Rows apply lists by default (rows not done first).
pub const ITEMS_LIMIT: usize = 200;
/// Bytes per read and write of one copy.
const CHUNK: usize = 1 << 20;
/// How long a foreground apply or resume may run by default, and at most (`--max`); a background
/// one (`start`) may run up to a day.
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
/// the window copies it), so a name can never reach past its folder; or a named data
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
    nt_open_as(root, name, access, share, disposition, options, A_NORMAL)
}

/// `nt_open` with the attributes a file made new gets (`A_ENCRYPTED`: made encrypted for this user,
/// as the window's copy makes the copy of an encrypted file).
fn nt_open_as(root: HANDLE, name: &[u16], access: u32, share: u32, disposition: u32, options: u32, attrs: u32) -> Result<OwnedHandle, i32> {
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
    let status = unsafe { NtCreateFile(&mut h, access, &oa, &mut io, std::ptr::null(), attrs, share, disposition, options, std::ptr::null(), 0) };
    if status < 0 {
        return Err(status);
    }
    // SAFETY: a handle just made, owned by nothing else.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as _) })
}

/// IO_REPARSE_TAG_CLOUD and its sixteen provider variants (IO_REPARSE_TAG_CLOUD_1..F: the
/// variant in bits 12-15).
fn cloud_tag(tag: u32) -> bool {
    tag & 0xFFFF_0FFF == 0x9000_001A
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
    pub(crate) fn is_link(&self) -> bool {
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

/// Whether the open item's volume refuses the 128-bit file id query (FileIdInfo: FAT32 and exFAT
/// answer error 87, measured, as do some servers), so its identity is the older 64-bit index, which
/// on FAT and exFAT names a PLACE (the entry's slot in its folder), not a file: it moves when the
/// item is renamed (`cli_guard`, "FAT and exFAT"). The shared guard falls back on that same answer.
/// Used only for an EMPTY folder a run made (`drop_empty_folder`): one renamed back and forth there
/// still goes; a file is never judged by it.
fn ids_are_places(h: HANDLE) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx};
    // SAFETY: plain data, filled by the call.
    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: an open handle and a struct of the size given.
    let ok = unsafe { GetFileInformationByHandleEx(h, FileIdInfo, (&mut info as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) } != 0;
    !ok && matches!(std::io::Error::last_os_error().raw_os_error(), Some(1 | 50 | 87))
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
        let tagged = GetFileInformationByHandleEx(h, FileAttributeTagInfo, (&mut t as *mut FILE_ATTRIBUTE_TAG_INFO).cast(), size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32) != 0;
        // FAT32 and exFAT (measured on a stick: error 87), and some servers (1 or 50), do not answer
        // the tag query: the attributes come from FileBasicInfo below, as the guard's own looks
        // take them (`cli_guard`, "FAT and exFAT").
        let untagged = !tagged && matches!(std::io::Error::last_os_error().raw_os_error(), Some(1 | 50 | 87));
        if !tagged && !untagged {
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
        // Without the tag: such a volume holds no reparse point, so a reparse bit there all the
        // same is a link of no known kind (the surrogate bit alone): never a plain file or folder.
        let (attrs, tag) = if tagged { (t.FileAttributes, t.ReparseTag) } else { (b.FileAttributes, SURROGATE) };
        Ok(Info {
            attrs,
            tag: if attrs & A_REPARSE != 0 { tag } else { 0 },
            size: if attrs & A_DIRECTORY != 0 { 0 } else { s.EndOfFile.max(0) as u64 },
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

// Deletes: the open file (or empty folder) is marked deleted on its own handle by the guard's
// `delete_by_handle(.., true)`: POSIX semantics and read-only ignored where the file system has
// them (a read-only file this run made, a move's read-only original; the window's
// `copy::remove_file` clears the flag first). Elsewhere (FAT, exFAT, older servers) the classic
// delete is tried first; only when it is refused on a read-only file with one name is the flag
// cleared, through a second handle opened from this one, the delete tried again, and the flag set
// back when that fails too. Earlier this module carried the first two steps as its own
// `delete_by`.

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

/// The open file's named data streams (the main one left out): each one's name as Windows gives it
/// (`:name:$DATA`) and its size in bytes.
pub(crate) fn streams(h: HANDLE) -> std::io::Result<Vec<(Vec<u16>, i64)>> {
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
            out.push((name, e.StreamSize));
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
    let st = unsafe { NtQueryEaFile(src, &mut io, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, 0, std::ptr::null(), 0, std::ptr::null(), 1) };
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

/// The digest a plan binds besides its rows: SHA-256 over its id, time, mode, rule,
/// verify, destination (path, identity, drive), sources (paths, identities) and excludes, as one
/// canonical JSON text (keys sorted). Stored in the plan file, recorded in apply's mark and the run's
/// head; every later step compares all three.
pub(crate) fn plan_digest(p: &PlanFile) -> String {
    let repr = |x: &Path| serde_json::to_value(crate::paths::serde_path::to_repr(x.as_os_str())).unwrap_or(serde_json::Value::Null);
    // Each row's own answer, by its place: an answer edited in turns a skip into a replace as surely
    // as an edited rule would.
    let answers: Vec<serde_json::Value> = p.rows.iter().filter_map(|r| r.answer.as_ref().map(|a| serde_json::json!([repr(&r.rel), a]))).collect();
    let v = serde_json::json!({
        "app": p.app, "format": p.format, "id": p.id, "made": p.made, "mode": p.mode, "if_exists": p.if_exists, "verify": p.verify,
        "dest": repr(&p.dest), "dest_id": p.dest_id, "dest_volume": p.dest_volume,
        "sources": p.sources.iter().map(|s| repr(s)).collect::<Vec<_>>(), "source_ids": p.source_ids, "excludes": p.excludes,
        "download": p.download, "dest_base": p.dest_base.as_deref().map(repr), "dest_base_id": p.dest_base_id,
        "dest_make": p.dest_make.iter().map(|n| repr(n)).collect::<Vec<_>>(), "answers": answers,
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

/// Where a judged root was reached.
pub(crate) enum Reached {
    /// On this PC's own disks: the guard's walk.
    Local(guard::Walked),
    /// On a share or a drive letter mapped to one: the last folder reached by handle from the
    /// share's root (for a file, the folder it is in), and the names below the root.
    Net { folder: OwnedHandle, names: Vec<OsString>, is_folder: bool },
}

impl Reached {
    fn folder_raw(&self) -> HANDLE {
        match self {
            Reached::Local(w) => w.folder().map_or(std::ptr::null_mut(), |h| h.as_raw_handle() as HANDLE),
            Reached::Net { folder, .. } => raw(folder),
        }
    }

    fn is_folder(&self) -> bool {
        match self {
            Reached::Local(w) => w.is_folder(),
            Reached::Net { is_folder, .. } => *is_folder,
        }
    }

    fn last_name(&self) -> Option<OsString> {
        match self {
            Reached::Local(w) => w.names().last().cloned(),
            Reached::Net { names, .. } => names.last().cloned(),
        }
    }

    /// Where its free space is asked: the walked path on this PC (a junction's target included),
    /// the judged path on a share.
    fn space_at(&self, judged: &Checked) -> PathBuf {
        match self {
            Reached::Local(w) => w.as_path().to_path_buf(),
            Reached::Net { .. } => judged.as_path().to_path_buf(),
        }
    }
}

/// ASCII letters compared case-blind, every other unit exactly.
fn eq_ci(a: u16, b: u16) -> bool {
    let low = |c: u16| if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) { c + 32 } else { c };
    low(a) == low(b)
}

pub(crate) fn starts_ci(v: &[u16], pre: &str) -> bool {
    let p: Vec<u16> = pre.encode_utf16().collect();
    v.len() >= p.len() && v.iter().zip(&p).all(|(a, b)| eq_ci(*a, *b))
}

/// Whether a drive letter leads to another machine: its type is remote, or Windows' drive table
/// (read locally, nothing contacted) names a network redirector for it (a mapped drive, WebDAV, a
/// `subst` onto a share).
fn remote_letter(l: u16) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    let root = [l, u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: a NUL-ended root path.
    if unsafe { GetDriveTypeW(root.as_ptr()) } == 4 {
        return true;
    }
    guard::dos_target(l).is_some_and(|t| starts_ci(&t, r"\??\UNC\") || starts_ci(&t, r"\Device\Mup\") || String::from_utf16_lossy(&t).to_ascii_lowercase().contains("redirector"))
}

/// Whether a judged path is on another machine (`Services::net`): a share (`\\?\UNC\server\share\..`)
/// or a drive letter that leads to one; then the share's root as it is opened (`\\?\UNC\server\share\`,
/// `\\?\Z:\`) and the names below it. A path on this PC (or one that only leads to a share through a
/// junction on a local disk: the guard's walk refuses that) is None.
pub fn net_parts(c: &Checked) -> Option<(PathBuf, Vec<OsString>)> {
    const BSL: u16 = b'\\' as u16;
    let v: Vec<u16> = c.as_path().as_os_str().encode_wide().collect();
    let split = |rest: &[u16]| -> Vec<OsString> { rest.split(|&u| u == BSL).filter(|p| !p.is_empty()).map(OsString::from_wide).collect() };
    if starts_ci(&v, r"\\?\UNC\") {
        let mut it = v[8..].splitn(3, |&u| u == BSL);
        let (server, share) = (it.next()?, it.next()?);
        if server.is_empty() || share.is_empty() {
            return None;
        }
        let rest = it.next().unwrap_or(&[]);
        let root: Vec<u16> = [r"\\?\UNC\".encode_utf16().collect(), server.to_vec(), vec![BSL], share.to_vec(), vec![BSL]].concat();
        return Some((PathBuf::from(OsString::from_wide(&root)), split(rest)));
    }
    let letter = v.len() >= 6 && starts_ci(&v, r"\\?\") && v[4] < 128 && (v[4] as u8).is_ascii_alphabetic() && v[5] == u16::from(b':') && (v.len() == 6 || v[6] == BSL);
    if letter && remote_letter(v[4]) {
        let root: Vec<u16> = [r"\\?\".encode_utf16().collect(), vec![v[4], u16::from(b':'), BSL]].concat();
        return Some((PathBuf::from(OsString::from_wide(&root)), split(v.get(7..).unwrap_or(&[]))));
    }
    None
}

/// A judged root reached as itself: on this PC's own disks by the guard's walk (`PERSON`); on a
/// share, or a drive letter mapped to one (`Services::net`), by handle from the share's root
/// (`Services::net_open`), each name below it opened as itself relative to the one above
/// (`open_child_dir`): a link of any kind refused, never followed, an odd name refused, as the
/// guard's walk refuses them. A path that only leads to a share through a junction on a local disk
/// stays the guard's refusal (`network`).
pub(crate) fn reach(svc: &Services, c: &Checked) -> Result<Reached, guard::WalkRefusal> {
    use guard::WalkRefusal as W;
    let Some((root, parts)) = (svc.net)(c) else { return guard::walk(c, PERSON).map(Reached::Local) };
    let os = |e: &std::io::Error| W::Os(e.raw_os_error().unwrap_or(0) as u32);
    let mut cur = (svc.net_open)(&root).map_err(|e| match e.raw_os_error() {
        _ if comp::not_there(&e) => W::Missing { at: 0 },
        Some(267) => W::NotAFolder,
        None => W::Device,
        Some(_) => os(&e),
    })?;
    let n = parts.len();
    for (k, name) in parts.iter().enumerate() {
        match open_child_dir(raw(&cur), name) {
            Ok(h) => cur = h,
            Err(Open::NotFolder) if k + 1 == n => {
                let f = nt_open(raw(&cur), &units(name), READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS).map_err(|s| match s {
                    ST_NAME_NOT_FOUND | ST_PATH_NOT_FOUND => W::Missing { at: k },
                    ST_NAME_INVALID => W::OddName,
                    s => W::Os(dos(s) as u32),
                })?;
                if info(raw(&f)).map_err(|e| os(&e))?.is_link() {
                    return Err(W::Link);
                }
                return Ok(Reached::Net { folder: cur, names: parts, is_folder: false });
            }
            Err(Open::Link) => return Err(W::Link),
            Err(Open::Missing) => return Err(W::Missing { at: k }),
            Err(Open::NotFolder) => return Err(W::NotAFolder),
            Err(Open::Io(e)) if e.raw_os_error() == Some(123) => return Err(W::OddName),
            Err(Open::Io(e)) => return Err(os(&e)),
            Err(Open::Root(_)) => return Err(W::Device),
        }
    }
    Ok(Reached::Net { folder: cur, names: parts, is_folder: true })
}

/// A folder held for one folder's work: a root reached (`reach`) or a folder below it opened by
/// handle.
enum FolderH {
    Root(Reached),
    Below(OwnedHandle),
}

impl FolderH {
    fn raw(&self) -> HANDLE {
        match self {
            FolderH::Root(r) => r.folder_raw(),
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

/// A root (the destination, or a source) judged and reached again, its identity the plan's.
pub(crate) struct Root {
    pub checked: Checked,
    /// Its identity as the plan has it (None: the file system gave none, on a share, then and now).
    pub id: Option<(u64, [u8; 16])>,
    pub what: What,
    /// A source a move already renamed or emptied away (its rows are settled from the journal):
    /// never reached again.
    pub gone: bool,
}

impl Root {
    /// The folder a root is reached at: a folder root itself, a file root's folder (the file is
    /// then opened by name relative to it, so a file kept online only is a file there too).
    fn base(&self) -> Option<Checked> {
        if self.what == What::File { self.checked.parent() } else { Some(self.checked.clone()) }
    }

    /// The root reached again (`reach`), its identity compared with the plan's (equal also when
    /// the file system gives none, then and now), then `rel` below it opened name by name, each as
    /// itself: one folder held at the end, nothing above it.
    fn open(&self, svc: &Services, rel: &Path) -> Result<FolderH, Open> {
        if self.gone {
            return Err(Open::Root("gone"));
        }
        let base = self.base().ok_or(Open::Root("not_a_folder"))?;
        let r = reach(svc, &base).map_err(|r| Open::Root(if matches!(r, guard::WalkRefusal::Missing { .. }) { "gone" } else { r.word() }))?;
        if !r.is_folder() {
            return Err(Open::Root("not_a_folder"));
        }
        let rh = r.folder_raw();
        // A folder root is the plan's folder; a file root's folder is the folder the file is in
        // (the file itself is judged by its row).
        if self.what == What::Folder && identity(rh) != self.id {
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
            None => FolderH::Root(r),
        })
    }

    /// A file root's own name, as the plan names it (opened relative to its folder by `nt_open`,
    /// which takes only one plain name).
    fn file_name(&self) -> Option<OsString> {
        self.checked.as_path().file_name().map(OsStr::to_os_string)
    }
}

/// A destination the plan says is missing: its nearest folder that was there, and the names to
/// make below it.
pub(crate) struct MakeDest {
    pub base: Root,
    pub names: Vec<OsString>,
}

/// The plan's destination and sources, proved again.
pub(crate) struct Proven {
    pub dest: Root,
    pub sources: Vec<Root>,
    /// The destination's folders to make first (`make_dest`); the destination's identity is known
    /// once they are.
    pub make: Option<MakeDest>,
}

/// A refusal of the destination or a source met again at apply.
fn walk_refusal(label: &str, given: &Path, r: guard::WalkRefusal) -> Failure {
    use guard::WalkRefusal as W;
    match r {
        W::Network => Failure::refused(format!("The {label} is reached through a link onto another machine, which the command line does not follow, so nothing was done."), "link").with_path(given),
        W::Device => Failure::refused(format!("The {label} is on a drive the command line cannot open folder by folder (not a disk of this PC, nor a share), so nothing was done."), "device").with_path(given),
        W::Missing { .. } => Failure::new("changed", format!("The {label} is no longer there, so nothing was done.")).with_state("gone").with_path(given),
        W::Link => Failure::refused(format!("The {label} is reached through a link that the command line does not follow, so nothing was done."), "link").with_path(given),
        other => Failure::refused(format!("The {label} could not be walked to as itself, so nothing was done."), other.word()).with_path(given),
    }
}

/// The servers a plan's own paths name, for its paths judged again (a share it names, or one
/// mapped now).
pub(crate) fn plan_places<'a>(svc: &'a Services, plan: &PlanFile) -> TypedPlaces<'a> {
    let texts: Vec<PathBuf> = [plan.dest.clone()].into_iter().chain(plan.dest_base.clone()).chain(plan.sources.iter().cloned()).map(|p| comp::plain_form(&p)).collect();
    TypedPlaces { svc, servers: comp::typed_servers(texts.iter().map(|p| p.as_os_str())) }
}

/// An identity the plan keeps, read back: None when it keeps none; an unreadable text is a
/// damaged plan.
fn plan_id(text: &Option<String>) -> Result<Option<(u64, [u8; 16])>, Failure> {
    match text {
        None => Ok(None),
        Some(t) => parse_id(t).map(Some).ok_or_else(|| Failure::new("io", "The plan file is damaged.").with_state("damaged")),
    }
}

/// The destination and every source of the plan judged by the plan's own judge (its own paths, a
/// share only on a server the plan names or one mapped now), reached again (`reach`), and compared
/// with the plan by identity; the refused combinations judged again on the folders; for a move, a
/// source inside VibeCopy's own or a system folder refused. A destination to make: its nearest
/// folder that was there is proved instead (the folders below it are `make_dest`'s). `gone_ok[k]`:
/// source `k` may be missing (a move already renamed or emptied it away, as its journal says).
pub(crate) fn prove(svc: &Services, plan: &PlanFile, gone_ok: &[bool]) -> Result<Proven, Failure> {
    let places = plan_places(svc, plan);
    let judge = Judge { places: &places, cwd: &svc.cwd, look: &svc.look, probe: &*svc.probe };
    let dest_given = plan.dest.as_path();
    let changed = |why: &str, state: &'static str| Failure::new("changed", why.to_string()).with_state(state).with_path(dest_given);
    let own = vec![svc.paths.config.clone(), svc.paths.local_data.clone()];
    let (dest, make) = if plan.dest_make.is_empty() {
        let dest = match judge.judge(&comp::plain_form(dest_given)) {
            Ok((c, What::Folder)) => c,
            Ok((_, What::File)) => return Err(changed("The destination is a file now, so nothing was done.", "dest_changed")),
            Err(Refused::Missing) => return Err(changed("The destination folder is no longer there, so nothing was done.", "gone")),
            Err(r) => return Err(comp::refused("destination", dest_given, r)),
        };
        if let Some(f) = comp::dest_refused(svc, &dest, "destination", dest_given) {
            return Err(f);
        }
        let r = reach(svc, &dest).map_err(|r| walk_refusal("destination", dest_given, r))?;
        if !r.is_folder() {
            return Err(changed("The destination is not a folder now, so nothing was done.", "dest_changed"));
        }
        let want = plan_id(&plan.dest_id)?;
        let now_id = identity(r.folder_raw());
        if now_id != want {
            return Err(changed("The destination folder is not the folder the plan was made for (another folder now has its name, or it was moved), so nothing was done.", "dest_changed"));
        }
        if plan.dest_volume.is_some() && now_id.map(|i| i.0) != plan.dest_volume {
            return Err(changed("The destination's drive is not the one the plan was made for, so nothing was done.", "dest_changed"));
        }
        (Root { checked: dest, id: want, what: What::Folder, gone: false }, None)
    } else {
        // A destination to make: its nearest folder that was there, judged, reached and proved; the
        // names below it each one plain name a folder can have; the whole path the base and those
        // names (a plan is one or the other, never both).
        let damaged = || Failure::new("io", "The plan file is damaged.").with_state("damaged");
        let base_given = plan.dest_base.as_deref().ok_or_else(damaged)?;
        let base = match judge.judge(&comp::plain_form(base_given)) {
            Ok((c, What::Folder)) => c,
            Ok((_, What::File)) => return Err(changed("The folder the destination is made in is a file now, so nothing was done.", "dest_changed")),
            Err(Refused::Missing) => return Err(changed("The folder the destination is made in is no longer there, so nothing was done.", "gone")),
            Err(r) => return Err(comp::refused("destination", base_given, r)),
        };
        if let Some(f) = comp::dest_refused(svc, &base, "destination", dest_given) {
            return Err(f);
        }
        let r = reach(svc, &base).map_err(|r| walk_refusal("destination", dest_given, r))?;
        if !r.is_folder() {
            return Err(changed("The folder the destination is made in is not a folder now, so nothing was done.", "dest_changed"));
        }
        let want = plan_id(&plan.dest_base_id)?;
        let now_id = identity(r.folder_raw());
        if now_id != want || (plan.dest_volume.is_some() && now_id.map(|i| i.0) != plan.dest_volume) {
            return Err(changed("The folder the destination is made in is not the folder the plan was made for, so nothing was done.", "dest_changed"));
        }
        drop(r);
        let names: Vec<OsString> = plan.dest_make.iter().map(|n| n.as_os_str().to_os_string()).collect();
        if names.len() > comp::MAKE_DEST_MAX || names.iter().any(|n| !crate::paths::plain_name(n) || bad_name(n)) {
            return Err(damaged());
        }
        let full = guard::check_path(&comp::plain_form(dest_given), &svc.cwd, &places).map_err(|r| comp::refused("destination", dest_given, Refused::Path(r)))?;
        let mut built = base.as_path().to_path_buf();
        for n in &names {
            built.push(n);
        }
        if !crate::paths::same_path(&built, full.as_path()) {
            return Err(damaged());
        }
        if guard::inside_by_text(full.as_path(), &own) {
            return Err(core::path_refusal(&comp::APP, "destination", dest_given, Refusal::OwnFolder));
        }
        if comp::in_startup(&full) {
            return Err(Failure::refused("The destination is inside a Startup folder, where the command line copies nothing, so nothing was done.", "system_folder").with_path(dest_given));
        }
        let base_root = Root { checked: base, id: want, what: What::Folder, gone: false };
        (Root { checked: full, id: None, what: What::Folder, gone: false }, Some(MakeDest { base: base_root, names }))
    };
    // The folder judged for the combinations: the destination, or the folder it is made in.
    let there = make.as_ref().map_or(&dest.checked, |m| &m.base.checked);
    let mut sources = Vec::new();
    for (k, s) in plan.sources.iter().enumerate() {
        let st = comp::plain_form(s);
        let want = plan_id(plan.source_ids.get(k).unwrap_or(&None))?;
        let (c, what) = match judge.judge(&st) {
            Ok(x) => x,
            Err(Refused::Missing) if gone_ok.get(k).copied().unwrap_or(false) => {
                // Renamed or emptied away by this run's move (its journal says so): its rows are
                // settled from the journal, never from the source.
                let c = guard::check_path(&st, &svc.cwd, &places).map_err(|r| comp::source_refused(s, Refused::Path(r)))?;
                let what = if plan.rows.iter().any(|r| r.source == k && r.rel.components().count() == 1 && r.dir) { What::Folder } else { What::File };
                sources.push(Root { checked: c, id: want, what, gone: true });
                continue;
            }
            Err(Refused::Missing) => return Err(Failure::new("changed", "A source is no longer there, so nothing was done.").with_state("source_changed").with_path(s)),
            Err(r) => return Err(comp::source_refused(s, r)),
        };
        let source_changed = || Failure::new("changed", "A source is not the file or folder the plan was made from (another one has its name now, or it was moved), so nothing was done.").with_state("source_changed").with_path(s);
        let now = match what {
            What::Folder => {
                let r = reach(svc, &c).map_err(|r| walk_refusal("source", s, r))?;
                identity(r.folder_raw())
            }
            What::File => {
                let parent = c.parent().ok_or_else(source_changed)?;
                let r = reach(svc, &parent).map_err(|r| walk_refusal("source", s, r))?;
                let name = c.as_path().file_name().map(OsStr::to_os_string).unwrap_or_default();
                let h = nt_open(r.folder_raw(), &units(&name), READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS).map_err(|_| source_changed())?;
                let i = info(raw(&h)).map_err(|_| source_changed())?;
                if i.is_link() {
                    return Err(source_changed());
                }
                i.id
            }
        };
        if now != want {
            return Err(source_changed());
        }
        if what == What::Folder {
            let inside = guard::inside(&dest.checked, &[c.as_path().to_path_buf()]).and_then(|d| if d { Ok(true) } else { guard::inside(there, &[c.as_path().to_path_buf()]) });
            match inside {
                Ok(true) => return Err(Failure::refused("The destination is inside a source, or is the same folder as one, so the copy would copy itself.", "inside_source").with_path(s)),
                Ok(false) => {}
                Err(r) => return Err(comp::source_refused(s, Refused::Path(r))),
            }
        }
        // A copy into a source's own folder makes "(2)" copies beside it (the plan's keep-both rows);
        // a move there has nothing to do.
        if plan.mode == "move"
            && make.is_none()
            && let Some(parent) = c.parent()
            && guard::same_output(&parent, &dest.checked)
        {
            return Err(Failure::refused("A source of this move is already in the destination folder, so there is nothing to move.", "same_folder").with_path(s));
        }
        if plan.mode == "move" {
            let folder = if what == What::Folder { Some(c.clone()) } else { c.parent() };
            if let Some(f) = folder
                && let Some(r) = Protected::new(own.clone(), true).refuses(&f)
                && !(r == Refusal::SystemFolder && svc.elevated == Some(true) && !comp::in_startup(&f))
            {
                let state = if r == Refusal::SystemFolder { "system_folder" } else { "own_folder" };
                return Err(Failure::refused("A source of this move is inside VibeCopy's own folders or a system folder, whose files the command line never deletes, so nothing was done.", state).with_path(s));
            }
        }
        sources.push(Root { checked: c, id: want, what, gone: false });
    }
    Ok(Proven { dest, sources, make })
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
    /// walked): appliable refuses such a plan before anything is done.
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
    /// Rows put in place by a move's rename (the item itself, or inside a folder renamed whole).
    #[serde(default)]
    pub renamed: u64,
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
    /// Whether the plan can replace files (its rule, or a row's own overwrite answer): such a run
    /// is never undone.
    #[serde(default)]
    pub replaces: bool,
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
    /// still exactly that.
    /// `at`: the copy's identity read AFTER its rename into place, by the same handle (`id` is the
    /// temporary file's, which `made_ids` binds): on FAT and exFAT an id names the entry's place
    /// and moves with that rename, on NTFS and shares it is `id`. None on a line written before
    /// `at` was kept: such a line is then judged by `id`, so on a stick its copy is never taken
    /// for proved (undo leaves it, a move keeps its original).
    /// `missing`: what of the original did not travel (`ea_not_copied`, `streams_not_copied`), so
    /// a move resumed after a kill keeps its original as this attempt would have. None: everything
    /// travelled, or a line written before it was kept (a resume then looks again).
    #[serde(rename = "p")]
    Placed {
        row: u32,
        id: String,
        size: u64,
        mtime: u64,
        replaced: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        src: Option<SrcStamp>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        missing: Option<String>,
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
    /// A move's rename (one drive) is about to be done (before it is done).
    #[serde(rename = "rs")]
    RenameStart { row: u32 },
    /// The row went into place by a rename: the item itself (`id`: its identity), or a row inside a
    /// folder renamed whole (no id). Its original is gone with it.
    #[serde(rename = "rn")]
    Renamed {
        row: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// A missing destination folder (`level` below the folder that was there) is about to be made.
    #[serde(rename = "dm")]
    DestMkdir { level: u32 },
    /// That destination folder is there: made by this run (`made`), or found there (made by someone
    /// else meanwhile, never this run's to undo), with its identity (none: the file system gives none).
    #[serde(rename = "dd")]
    DestDir {
        level: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        made: bool,
    },
    /// What undo did to a destination folder this run made.
    #[serde(rename = "du")]
    DestUndone { level: u32, removed: bool },
}

/// A missing destination folder as the journal tells it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DestLevel {
    /// "About to make" was written.
    pub mkdir: bool,
    /// Recorded there: its identity (the inner None: the file system gives none).
    pub id: Option<Option<String>>,
    /// Made by this run.
    pub made: bool,
    /// Removed by undo.
    pub undone: bool,
}

/// The destination chain from the journal's lines (`levels` folders to make).
pub(crate) fn dest_chain(levels: usize, evs: &[Ev]) -> Vec<DestLevel> {
    let mut v = vec![DestLevel::default(); levels];
    for e in evs {
        match e {
            Ev::DestMkdir { level } => {
                if let Some(l) = v.get_mut(*level as usize) {
                    l.mkdir = true;
                }
            }
            Ev::DestDir { level, id, made } => {
                if let Some(l) = v.get_mut(*level as usize) {
                    l.id = Some(id.clone());
                    l.made = *made;
                }
            }
            Ev::DestUndone { level, removed } => {
                if let Some(l) = v.get_mut(*level as usize) {
                    l.undone = *removed;
                }
            }
            _ => {}
        }
    }
    v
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
    /// The identity after the rename into place (`Ev::Placed::at`).
    pub at: Option<String>,
    /// What of the original did not travel (`Ev::Placed::missing`).
    pub missing: Missing,
}

impl PlacedRec {
    /// The identity the copy has at its final name: `at`, else (a line from before) `id`.
    fn now_id(&self) -> &str {
        self.at.as_deref().unwrap_or(&self.id)
    }
}

/// A row's state, rebuilt from the journal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RowState {
    pub result: Option<String>,
    pub reason: Option<String>,
    pub placed: Option<PlacedRec>,
    /// Every temporary file's identity this run recorded for the row ("made" lines): undo takes
    /// back a placed copy only when its identity is one of these.
    pub made_ids: Vec<String>,
    pub dir: Option<String>,
    pub mkdir: bool,
    pub source_gone: bool,
    pub source_folder_gone: bool,
    /// A temporary file the journal names and nothing says is gone: its name and identity.
    pub temp: Option<(String, Option<String>)>,
    pub undone: Option<String>,
    /// A move's rename was about to be done (`rename_started`), and was done (`renamed`).
    pub rename_started: bool,
    pub renamed: bool,
}

impl Ev {
    fn row(&self) -> usize {
        match self {
            Ev::Temp { row, .. } | Ev::Made { row, .. } | Ev::Gone { row, .. } | Ev::Placed { row, .. } | Ev::Mkdir { row } | Ev::Dir { row, .. } | Ev::SourceGone { row } | Ev::SourceFolderGone { row } | Ev::Result { row, .. } | Ev::Undone { row, .. } | Ev::RenameStart { row } | Ev::Renamed { row, .. } => *row as usize,
            // The destination's own folders are no row.
            Ev::DestMkdir { .. } | Ev::DestDir { .. } | Ev::DestUndone { .. } => usize::MAX,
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
            Ev::Placed { id, size, mtime, replaced, src, at, missing, .. } => {
                st.placed = Some(PlacedRec { id: id.clone(), size: *size, mtime: *mtime, replaced: *replaced, src: src.clone(), at: at.clone(), missing: missing.as_deref().and_then(missing_note) });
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
            Ev::RenameStart { .. } => st.rename_started = true,
            // (Its original went with it: `gone()`.)
            Ev::Renamed { .. } => st.renamed = true,
            Ev::DestMkdir { .. } | Ev::DestDir { .. } | Ev::DestUndone { .. } => {}
        }
    }
}

impl RowState {
    /// A move's original is gone: deleted after its copy, or renamed into place.
    pub(crate) fn gone(&self) -> bool {
        self.source_gone || self.renamed
    }
}

/// The rows' states from the journal's lines, in order (a line naming no row of the plan is left
/// out). Rename lines count only in a run whose plan moves (in a copy run such a line is
/// planted, never acted on); a "renamed" or "placed" line is a claim the next attempt proves on
/// the target before the row counts as done (`Work::prove_claims`).
pub(crate) fn rebuild(rows: usize, evs: &[Ev], moves: bool) -> Vec<RowState> {
    let mut s = vec![RowState::default(); rows];
    for e in evs {
        if !moves && matches!(e, Ev::RenameStart { .. } | Ev::Renamed { .. }) {
            continue;
        }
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
/// hex>.part`, one plain name. Only such a name is ever opened from the journal.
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
        Ev::Placed { id, src, at, missing, .. } => parse_id(id).is_some() && src.as_ref().is_none_or(|s| parse_id(&s.id).is_some()) && at.as_deref().is_none_or(|a| parse_id(a).is_some()) && missing.as_deref().is_none_or(|m| missing_note(m).is_some()),
        Ev::Dir { id, .. } => parse_id(id).is_some(),
        Ev::Renamed { id, .. } | Ev::DestDir { id, .. } => id.as_deref().is_none_or(|i| parse_id(i).is_some()),
        _ => true,
    }
}

/// Every line of the run's journals, attempt by attempt, and how many lines were refused
/// (`line_ok`: a name that is not this run's temporary name, an identity not in its form); a torn
/// last line (a kill mid-write) is left out; more than JOURNAL_CAP bytes in all is `damaged`.
pub(crate) fn read_journal(c: &OwnFolder, id: &str) -> Result<(Vec<Ev>, u64), Failure> {
    read_journal_keyed(c, id, None, &|_| {})
}

/// A journal line's tag (the elevated-shell rule): HMAC-SHA256 under the run's key over the run id,
/// the attempt, the line's place in its attempt's file and the line itself, 64 hex.
fn line_tag(key: &MacKey, run: &str, attempt: u32, seq: u64, json: &[u8]) -> Option<String> {
    let mut data = format!("{run}\n{attempt}\n{seq}\n").into_bytes();
    data.extend_from_slice(json);
    cs::mac(key, &data).map(|t| crate::verify::hex(&t))
}

/// `read_journal`, and with `key` (a run an elevated apply recorded, read in an elevated shell) every
/// whole line must carry its tag (`line_tag`) or nothing is done (`run_damaged`); a torn last line
/// (a kill mid-write) is left out unread. Without a key a line's tag is set aside unread. Each file
/// is read once and its lines verified and parsed from that one buffer (`after` hears each read).
pub(crate) fn read_journal_keyed(c: &OwnFolder, id: &str, key: Option<&MacKey>, after: &dyn Fn(&str)) -> Result<(Vec<Ev>, u64), Failure> {
    let mut out = Vec::new();
    let mut refused = 0u64;
    let mut total = 0u64;
    for (attempt, name) in journal_names(c, id)? {
        let left = JOURNAL_CAP.saturating_sub(total);
        let bytes = guard::read_capped_at(c.held(), &name, left).map_err(|e| match e {
            guard::ReadRefusal::Io(e) => Failure::new("io", "The run's journal could not be read.").with_detail(core::os_words(&e)),
            guard::ReadRefusal::TooBig => Failure::new("io", "The run's journal is larger than VibeCopy reads.").with_state("damaged"),
            other => Failure::refused("The run's journal is not a regular file VibeCopy made.", other.word()),
        })?;
        after("journal");
        total += bytes.len() as u64;
        let pieces: Vec<&[u8]> = bytes.split(|&b| b == b'\n').collect();
        let mut seq = 0u64;
        for (k, line) in pieces.iter().enumerate() {
            if line.is_empty() {
                continue;
            }
            let (json, tag) = match line.iter().rposition(|&b| b == b'\t') {
                Some(p) => (&line[..p], Some(&line[p + 1..])),
                None => (&line[..], None),
            };
            if let Some(key) = key {
                // The last piece has no line end after it: a line a kill cut short, never acted on.
                if k + 1 == pieces.len() {
                    continue;
                }
                let want = line_tag(key, id, attempt, seq, json);
                let tagged = matches!((tag, want.as_deref()), (Some(t), Some(w)) if cs::same_tag(t, w.as_bytes()));
                if !tagged {
                    return Err(Failure::refused("This shell is elevated and a line of the run's journal was not written by its elevated commands (another program wrote it, or a command without administrator rights), so nothing was done.", "run_damaged"));
                }
                seq += 1;
            }
            match serde_json::from_slice::<Ev>(json) {
                Ok(e) if line_ok(id, &e) => out.push(e),
                Ok(_) => refused += 1,
                Err(_) => {}
            }
        }
    }
    Ok((out, refused))
}

/// One attempt's journal: made new in the copies folder by its handle, appended line by line; for
/// a run an elevated apply recorded, each line tagged with the run's key (`line_tag`).
struct Log {
    file: std::fs::File,
    /// The run's key, its id, the attempt and the next line's place.
    mac: Option<(MacKey, String, u32, u64)>,
}

impl Log {
    fn keyed(c: &OwnFolder, id: &str, attempt: u32, key: Option<MacKey>) -> Result<Log, Failure> {
        let name = format!("{id}.log{attempt}");
        let file = guard::create_shared_at(c.held(), OsStr::new(&name), guard::Share { read: true, ..guard::Share::default() }).map_err(|e| Failure::new("io", "The run's journal could not be made, so nothing was changed.").with_detail(at_words(&e)))?;
        Ok(Log { file, mac: key.map(|k| (k, id.to_string(), attempt, 0)) })
    }

    /// One line, written whole before the call returns (a killed process loses nothing written);
    /// a line that comes BEFORE the change it records (a temporary file about to be made, a folder
    /// about to be made) is also flushed to the drive first.
    fn put(&mut self, e: &Ev) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(e).map_err(std::io::Error::other)?;
        if let Some((key, run, attempt, seq)) = &mut self.mac {
            let tag = line_tag(key, run, *attempt, *seq, &line).ok_or_else(|| std::io::Error::other("the journal line's tag could not be made"))?;
            line.push(b'\t');
            line.extend_from_slice(tag.as_bytes());
            *seq += 1;
        }
        line.push(b'\n');
        self.file.write_all(&line)?;
        if matches!(e, Ev::Temp { .. } | Ev::Mkdir { .. } | Ev::RenameStart { .. } | Ev::DestMkdir { .. }) {
            self.file.sync_data()?;
        }
        Ok(())
    }
}

/// The number of a run's next attempt: past every journal there is. An undo or discard that was cut
/// short made its journals without the run's record counting them, and a journal is only made new.
fn next_attempt(c: &OwnFolder, head: &Head) -> Result<u32, Failure> {
    let made = journal_names(c, &head.id)?.last().map_or(0, |(n, _)| *n);
    Ok(head.attempts.max(made) + 1)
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

/// A lock key for a folder known by its path only (a destination still to make, a folder on a
/// server that gives no ids): `p` and 32 hex of the SHA-256 of its path in lower case.
fn text_key(p: &Path) -> String {
    let t = crate::paths::long(p).to_string_lossy().to_lowercase();
    let d = crate::verify::sha256(t.as_bytes()).map(|d| crate::verify::hex(&d)).unwrap_or_default();
    format!("p{}", &d[..d.len().min(32)])
}

fn take_dest_locks(c: &OwnFolder, keys: &[String]) -> Result<Vec<guard::Lock>, Failure> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for key in keys {
        if !seen.insert(key.clone()) {
            continue;
        }
        match c.lock(&format!("dest-{key}.lock")) {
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
    svc: &'a Services,
    /// Sources a move found on another drive than the destination (a rename said so): copied.
    no_rename: HashSet<usize>,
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

/// A move's file row done with its copy in place and its original kept for a reason that may
/// pass (in use, it or its copy looked changed, Verify could not prove the copy): `--retry-failed`
/// tries to let that original go again, checked as the first time (`finish_move`). Never one
/// kept because something of it did not travel (`ea_not_copied`, `streams_not_copied`): the copy
/// in place still lacks that.
fn kept_may_pass(mode: &str, l: &Laid, st: &RowState) -> bool {
    mode == "move"
        && !l.dir
        && matches!(l.ask, Ask::Copy | Ask::Replace | Ask::KeepBoth)
        && st.result.as_deref() == Some("done")
        && st.placed.is_some()
        && !st.gone()
        && matches!(st.reason.as_deref(), Some("in_use" | "changed" | "copy_changed" | "not_verified"))
}

/// Whether any row is a move's original a retry may still let go (`kept_may_pass`).
fn any_kept_may_pass(mode: &str, laid: &[Laid], st: &[RowState]) -> bool {
    laid.iter().zip(st).any(|(l, s)| kept_may_pass(mode, l, s))
}

/// A move run whose counts say it kept originals, their copies in place.
fn kept_any(head: &Head) -> bool {
    head.mode == "move" && head.counts.source_kept > 0
}

/// A move run that ended with an original kept for a reason that may pass, its copy in place:
/// `partial` now, while 0.2.5 ended such a run `done`. Such a done run is resumed with
/// `--retry-failed`; one whose kept originals all lack something that did not travel stays done.
/// Its counts first (a run that kept none), then its plan and journal (for an elevated shell, the
/// lines its key proves) say whether a row may pass; a plan that cannot be read is refused as
/// resume refuses it (`done_plan_gone`), a journal that cannot be read counts as none. This is
/// `start resume`'s look only: resume itself judges the journal it reads once and acts on.
fn kept_originals(svc: &Services, c: &OwnFolder, head: &Head, rec: Option<&RunRecord>) -> Result<bool, Failure> {
    if !kept_any(head) {
        return Ok(false);
    }
    let (plan, laid, _) = load_plan(svc, &head.plan).map_err(|_| done_plan_gone())?;
    let Ok((evs, _)) = read_journal_keyed(c, &head.id, rec.map(|r| &r.key), &|_| {}) else { return Ok(false) };
    Ok(any_kept_may_pass(&plan.mode, &laid, &rebuild(laid.len(), &evs, plan.mode == "move")))
}

/// A done move that kept originals whose plan is gone, older than 30 days or unreadable: no retry
/// can try those originals again without it, and there is nothing to end (discard refuses a done
/// run). resume, resume --retry-failed and start resume all answer this.
fn done_plan_gone() -> Failure {
    Failure::refused("That run is done and its plan is gone, older than 30 days or unreadable, so the originals it kept cannot be tried again; the files are where the run left them.", "done")
}

/// Why a copy left something of the original behind (None: everything travelled).
type Missing = Option<&'static str>;

/// A placed line's `missing` as one of the notes a copy gives; anything else is no line of ours.
fn missing_note(m: &str) -> Missing {
    ["ea_not_copied", "streams_not_copied"].into_iter().find(|n| *n == m)
}

/// What of the original's extended attributes and named streams the copy lacks, looked at on the
/// two open files: `ea_not_copied` when the copy's extended attributes are not the original's size
/// (as `copy_eas` checks them), `streams_not_copied` when a named stream of the original is not on
/// the copy at the same size (a stream cut short by a stop). Names and sizes only, never the bytes:
/// this runs for every placed file a resume finds. A look that cannot be made counts as missing.
fn extra_missing(src: HANDLE, copy: HANDLE) -> Missing {
    let eas = match ea_size(src) {
        Some(0) => true,
        Some(n) => ea_size(copy) == Some(n),
        None => false,
    };
    if !eas {
        return Some("ea_not_copied");
    }
    let kept = match (streams(src), streams(copy)) {
        // Each of the original's (name, size) on the copy too.
        (Ok(s), Ok(c)) => s.iter().all(|n| c.contains(n)),
        _ => false,
    };
    (!kept).then_some("streams_not_copied")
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
        let h = self.proven.dest.open(self.svc, rel)?;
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
            SrcAt::Root => root.open(self.svc, Path::new(""))?,
            SrcAt::In { dir, .. } => root.open(self.svc, dir)?,
        };
        let r = h.raw();
        self.sfold = Some((key, h));
        Ok((r, name))
    }

    /// The folder row `i`'s source is in, held apart from `sfold` (a rename moves the source out of
    /// it), and the source's name there: for a source folder that is a root, its own parent reached
    /// again (`reach`) and its name; else as `source_folder`.
    fn source_parent(&mut self, i: usize) -> Result<(FolderH, OsString), Open> {
        let l = self.laid[i].clone();
        let root = &self.proven.sources[l.source];
        if root.gone {
            return Err(Open::Root("gone"));
        }
        match (&l.src, root.what) {
            (SrcAt::Root, What::Folder) => {
                let parent = root.checked.parent().ok_or(Open::NotFolder)?;
                let name = root.checked.as_path().file_name().map(OsStr::to_os_string).ok_or(Open::NotFolder)?;
                let r = reach(self.svc, &parent).map_err(|r| Open::Root(if matches!(r, guard::WalkRefusal::Missing { .. }) { "gone" } else { r.word() }))?;
                if !r.is_folder() {
                    return Err(Open::Root("not_a_folder"));
                }
                Ok((FolderH::Root(r), name))
            }
            (SrcAt::Root, What::File) => Ok((root.open(self.svc, Path::new(""))?, root.file_name().ok_or(Open::Missing)?)),
            (SrcAt::In { dir, name }, _) => Ok((root.open(self.svc, dir)?, name.clone())),
        }
    }

    /// Whether a move may try a rename for row `i`'s source: the plan moves, its source's drive is
    /// the destination's (or one of them is not known: the rename then says), and no rename from
    /// that source has said "another drive" yet (the window's `try_rename`).
    fn try_rename(&self, i: usize) -> bool {
        let k = self.laid[i].source;
        if self.plan.mode != "move" || self.no_rename.contains(&k) || self.proven.sources.get(k).is_none_or(|r| r.gone) {
            return false;
        }
        let src = self.plan.source_ids.get(k).cloned().flatten().as_deref().and_then(parse_id).map(|(s, _)| s);
        let dst = self.plan.dest_volume.or_else(|| self.proven.dest.id.map(|(s, _)| s));
        match (src, dst) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
    }

    /// A move's rename of row `i`'s source into its place, by handle (`FileRenameInformation` with
    /// the destination folder as `RootDirectory`): the source opened as itself with delete access
    /// (relative to its folder) and proved the plan's (identity; for a file also size and time), a
    /// "rename started" line first, a "renamed" line after. None: no rename (another drive, a file
    /// or folder in use, anything the copy route decides better): the row is copied instead.
    /// `replace`: the plan's file at the target is held and replaced in one step (`replace_target`).
    fn rename_into(&mut self, i: usize, dfolder: HANDLE, target: &[u16], replace: bool) -> Result<Option<Out>, Fatal> {
        let l = self.laid[i].clone();
        let row = self.plan.rows[i].clone();
        // A handle open inside a source folder stops it from being renamed.
        self.sfold = None;
        let (sp, sname) = match self.source_parent(i) {
            Ok(x) => x,
            Err(Open::Root(w)) if w != "gone" => return Err(Fatal(root_failure(w))),
            Err(_) => return Ok(None),
        };
        // A folder goes whole only when it holds exactly what the plan moves: every row below it a
        // plain copy or a folder to make (no link, nothing skipped, nothing left out by --exclude),
        // and its tree on disk now has those names and no others (a file saved there since the
        // plan would go along unplanned): else its items go one by one.
        if l.dir && !self.whole_folder_ok(i, sp.raw(), &sname) {
            return Ok(None);
        }
        let kind = if l.dir { DIRECTORY_FILE } else { NON_DIRECTORY_FILE };
        let Ok(h) = nt_open(sp.raw(), &units(&sname), DELETE | READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, kind | OPEN_REPARSE | SYNCHRONOUS) else { return Ok(None) };
        let Ok(hi) = info(raw(&h)) else { return Ok(None) };
        let want = row.id.as_deref().and_then(parse_id);
        let same = !hi.is_link() && hi.is_dir() == l.dir && (row.id.is_none() || hi.id == want) && (l.dir || (hi.size == row.size && hi.mtime == row.mtime));
        // A file kept online only stays a copy's (the cloud client's file is not renamed away
        // under it) unless the plan downloads; then it is copied too, as its data must come down.
        if !same || hi.placeholder() {
            return Ok(None);
        }
        self.put(Ev::RenameStart { row: i as u32 })?;
        dev_pause("before_rename");
        if replace {
            match self.replace_target(&h, dfolder, target, &row, (sp.raw(), &units(&sname))) {
                Ok(()) => {}
                // The file there is not the plan's, or is open for writing: the row's own outcome.
                Err(out @ Out::NotDone("changed" | "in_use", _)) => return Ok(Some(out)),
                // Anything else (another drive, a server that will not): copied instead.
                Err(_) => return Ok(None),
            }
        } else {
            match rename_by(raw(&h), dfolder, target, false) {
                Ok(()) => {}
                // ERROR_NOT_SAME_DEVICE: this source is on another drive; its rows are copied.
                Err(e) if e.raw_os_error() == Some(17) => {
                    self.no_rename.insert(l.source);
                    return Ok(None);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(Some(Out::NotDone("changed", Some("something of that name is there now".into())))),
                // In use (a file open inside a folder, say): copied instead, as the window does.
                Err(_) => return Ok(None),
            }
        }
        self.put(Ev::Renamed { row: i as u32, id: hi.id.map(comp::id_text) })?;
        dev_pause("after_rename");
        let what = match (l.dir, replace) {
            (true, _) => "made",
            (false, true) => "replaced",
            (false, false) => "copied",
        };
        Ok(Some(Out::DoneNote(what, "renamed")))
    }

    /// Whether folder row `i` (named `name` in the source folder `parent`) may go whole: the plan
    /// has no --exclude, every row below it is a copy or a folder to make, and its tree on disk
    /// (listed by handle, folder by folder, nothing followed) holds exactly those names and nothing
    /// else, no link anywhere, each entry still the plan's (its file id; a file also its size and
    /// modified time), so a file replaced or changed since the plan goes item by item
    /// (and is `changed` there).
    fn whole_folder_ok(&self, i: usize, parent: HANDLE, name: &OsStr) -> bool {
        if !self.plan.excludes.is_empty() {
            return false;
        }
        let below: Vec<usize> = (i + 1..self.laid.len()).take_while(|&k| self.plan.rows[k].rel.starts_with(&self.plan.rows[i].rel) && self.plan.rows[k].source == self.plan.rows[i].source).collect();
        if below.iter().any(|&k| !matches!(self.plan.rows[k].action.as_str(), "copy" | "make") || self.plan.rows[k].link) {
            return false;
        }
        let Ok(top) = open_child_dir(parent, name) else { return false };
        // The folder at `h` holds exactly the children rows of `row`.
        fn same(w: &Work, row: usize, h: HANDLE, budget: &mut usize) -> bool {
            let Some(listed) = list_all(h) else { return false };
            let rel = &w.plan.rows[row].rel;
            let kids: Vec<usize> = (row + 1..w.laid.len()).take_while(|&k| w.plan.rows[k].rel.starts_with(rel) && w.plan.rows[k].source == w.plan.rows[row].source).filter(|&k| w.laid[k].parent == Some(row)).collect();
            if listed.len() != kids.len() {
                return false;
            }
            for e in &listed {
                if e.link {
                    return false;
                }
                let Some(&k) = kids.iter().find(|&&k| w.plan.rows[k].rel.file_name() == Some(e.name.as_os_str())) else { return false };
                let r = &w.plan.rows[k];
                if w.laid[k].dir != e.dir {
                    return false;
                }
                // The very entry the plan saw: its id (where the plan has one), a file's size and time.
                let id_ok = match r.id.as_deref().and_then(parse_id) {
                    Some((_, id)) => id == e.id,
                    None => r.id.is_none(),
                };
                if !id_ok || (!e.dir && (r.size != e.size || r.mtime != e.mtime)) {
                    return false;
                }
                *budget = budget.saturating_sub(1);
                if *budget == 0 {
                    return false;
                }
                if e.dir {
                    let Ok(sub) = open_child_dir(h, &e.name) else { return false };
                    if !same(w, k, raw(&sub), budget) {
                        return false;
                    }
                }
            }
            true
        }
        let mut budget = below.len() + 1;
        same(self, i, raw(&top), &mut budget)
    }

    /// Whether row `i`'s target (at its name in its destination folder, opened as itself, no link)
    /// passes `ok`. A destination root that is no longer the plan's stops the run.
    fn target_holds(&mut self, i: usize, ok: &dyn Fn(&Info) -> bool) -> Result<bool, Fatal> {
        let l = self.laid[i].clone();
        let folder = match self.dest_folder(&l.tdir) {
            Ok(h) => h,
            Err(Open::Root(w)) => return Err(Fatal(root_failure(w))),
            Err(_) => return Ok(false),
        };
        let there = nt_open(folder, &units(&l.tname), READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, OPEN_REPARSE | SYNCHRONOUS).ok().and_then(|h| info(raw(&h)).ok());
        Ok(there.is_some_and(|t| !t.is_link() && ok(&t)))
    }

    /// A row an earlier attempt's journal says is in place counts as done only when its
    /// target proves it. "renamed" (a move's rename, or inside a folder renamed whole): the target
    /// holds the source's own identity (a rename keeps it), so a row without one runs again;
    /// "placed": the target holds the recorded identity (where the rename into place put it, on
    /// FAT and exFAT not the temporary file's), size and modified time. A claim that fails is
    /// dropped and the row runs again (its source, its target judged afresh).
    fn prove_claims(&mut self, i: usize) -> Result<(), Fatal> {
        if finished(&self.st[i]) {
            return Ok(());
        }
        if self.st[i].renamed {
            let want = self.plan.rows[i].id.as_deref().and_then(parse_id);
            let dir = self.laid[i].dir;
            let proved = want.is_some() && self.target_holds(i, &|t| t.id == want && t.is_dir() == dir)?;
            if !proved {
                self.st[i].renamed = false;
            }
        }
        if let Some(p) = self.st[i].placed.clone() {
            // A copy carries its source's size and modified time: the placed file must have both.
            let (size, mtime) = (self.plan.rows[i].size, self.plan.rows[i].mtime);
            let proved = p.size == size && p.mtime == mtime && self.target_holds(i, &|t| !t.is_dir() && comp::id_text(t.id.unwrap_or_default()) == p.now_id() && t.size == p.size && t.mtime == p.mtime)?;
            if !proved {
                self.st[i].placed = None;
            }
        }
        Ok(())
    }

    /// A rename a kill cut short (its "started" line, no "renamed" line): done when the target now
    /// holds the source itself (the row's identity), recorded so; else nothing happened.
    fn settle_rename(&mut self, i: usize) -> Result<(), Fatal> {
        let l = self.laid[i].clone();
        let Some(want) = self.plan.rows[i].id.as_deref().and_then(parse_id) else { return Ok(()) };
        let folder = match self.dest_folder(&l.tdir) {
            Ok(h) => h,
            Err(Open::Root(w)) => return Err(Fatal(root_failure(w))),
            Err(_) => return Ok(()),
        };
        let there = nt_open(folder, &units(&l.tname), READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, OPEN_REPARSE | SYNCHRONOUS).ok().and_then(|h| info(raw(&h)).ok());
        if there.is_some_and(|t| !t.is_link() && t.id == Some(want)) {
            self.put(Ev::Renamed { row: i as u32, id: Some(comp::id_text(want)) })?;
        }
        Ok(())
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
        // Only exactly this run's temporary name, one plain name, is ever opened (the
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
                if ok && guard::delete_by_handle(&h, true).is_ok() {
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
                    // Read at its final name: that identity is also where it is now (`at`).
                    Some(i) => self.put(Ev::Placed { row: row as u32, id: comp::id_text(i.id.unwrap_or_default()), size: i.size, mtime: i.mtime, replaced: self.laid[row].ask == Ask::Replace, src: None, at: Some(comp::id_text(i.id.unwrap_or_default())), missing: None })?,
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
    /// the run's start and now); anything else is left alone. Only on resume, discard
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
                        .is_some_and(|fh| info(raw(&fh)).is_ok_and(|i| !i.is_link() && i.attrs & A_REPARSE == 0 && i.links == 1) && guard::delete_by_handle(&fh, true).is_ok());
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
            // A rename cut short: done when the target now holds the source itself.
            if self.st[i].rename_started && !self.st[i].renamed && self.st[i].placed.is_none() && !finished(&self.st[i]) {
                self.settle_rename(i)?;
            }
            // A "renamed" or "placed" line of an earlier attempt is a claim: proved on the target,
            // else the row runs again.
            self.prove_claims(i)?;
        }
        self.sweep_unlisted()?;
        self.let_go();
        for i in 0..self.laid.len() {
            if self.halt_now() {
                break;
            }
            let st = &self.st[i];
            // A move's original kept: let go on a retry, its row counted done already.
            let again = retry && kept_may_pass(&self.plan.mode, &self.laid[i], st);
            if finished(st) && !again {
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
            if matches!(out, Out::Done(_) | Out::DoneNote(..)) && !again {
                self.progress.rows_done += 1;
                if !self.laid[i].dir && matches!(self.laid[i].ask, Ask::Copy | Ask::Replace | Ask::KeepBoth) {
                    self.progress.bytes_done += self.plan.rows[i].size;
                }
            }
            self.tell(None);
        }
        self.let_go();
        // A move's emptied source folders, deepest first, once nothing of the plan is left to do
        // (a folder renamed whole went with its rename).
        if self.plan.mode == "move" && self.halted.is_none() && (0..self.laid.len()).all(|i| finished(&self.st[i])) {
            for i in (0..self.laid.len()).rev() {
                if self.laid[i].dir && matches!(self.laid[i].ask, Ask::Make | Ask::Merge) && !self.st[i].source_folder_gone && !self.st[i].renamed {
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
        // Renamed by an attempt killed before its outcome: done.
        if self.st[i].renamed {
            return Ok(Out::DoneNote(if l.dir { "made" } else { "copied" }, "renamed"));
        }
        // Inside a folder a move renamed whole: it went with it (recorded, so its original counts
        // as gone and nothing more is done to it).
        if let Some(p) = l.parent
            && self.st[p].renamed
        {
            self.put(Ev::Renamed { row: i as u32, id: None })?;
            return Ok(Out::DoneNote(if l.dir { "made" } else { "copied" }, "renamed"));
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
        // Another source of this plan has a folder of the same name, and its row put that folder
        // here a moment ago (two cards' DCIM into a place that had none): this one goes into it,
        // as the window merges the two. Only the very folder this run made or renamed there.
        if let Ok(h) = open_child_dir(parent, &l.tname)
            && self.made_earlier(i, raw(&h))
        {
            return Ok(Out::Done("merged"));
        }
        // A move on one drive: the folder goes whole by a rename, as the window's does (only a
        // folder the destination does not have; never a "(2)" folder: a move never keeps both).
        if self.plan.rows[i].action == "make"
            && !self.st[i].mkdir
            && self.try_rename(i)
            && let Some(out) = self.rename_into(i, parent, &n, false)?
        {
            return Ok(out);
        }
        // The rename may have let the destination folder go (it holds no other handle): again.
        let parent = match self.dest_folder(&l.tdir) {
            Ok(h) => h,
            Err(o) => return self.open_out(o),
        };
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

    /// Whether the folder at `h` (at row `i`'s target) is the one an earlier row of this run put at
    /// that very place: made there (its recorded identity) or renamed there (its source's own
    /// identity, which a rename keeps). A file system that gives no identity proves nothing.
    fn made_earlier(&self, i: usize, h: HANDLE) -> bool {
        let Some(id) = identity(h) else { return false };
        let l = &self.laid[i];
        let at = l.tdir.join(&l.tname);
        (0..i).any(|k| {
            let o = &self.laid[k];
            if !o.dir || o.ask != Ask::Make || self.st[k].result.as_deref() != Some("done") || !crate::paths::same_path(&o.tdir.join(&o.tname), &at) {
                return false;
            }
            let made = self.st[k].dir.as_deref().and_then(parse_id);
            let renamed = if self.st[k].renamed { self.plan.rows[k].id.as_deref().and_then(parse_id) } else { None };
            made == Some(id) || renamed == Some(id)
        })
    }

    /// The attributes of row `i`'s source folder, looked at as itself.
    fn source_dir_attrs(&mut self, i: usize) -> Option<u32> {
        let l = self.laid[i].clone();
        let root = &self.proven.sources[l.source];
        match &l.src {
            SrcAt::Root => {
                let f = root.open(self.svc, Path::new("")).ok()?;
                info(f.raw()).ok().map(|x| x.attrs)
            }
            SrcAt::In { dir, name } => {
                let f = root.open(self.svc, dir).ok()?;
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
        // The folder the plan saw: by identity; on a server that gave none, by name.
        let want = self.plan.rows[i].there_id.as_deref().and_then(parse_id);
        match open_child_dir(parent, &l.tname) {
            Ok(h) if identity(raw(&h)) == want => Ok(Out::Done("merged")),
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
        // A copy placed by an attempt killed before its outcome: done; a move's original then goes,
        // unless something of it did not travel.
        if let Some(p) = self.st[i].placed.clone() {
            if self.plan.mode == "move" && !self.st[i].gone() {
                return self.finish_move(i, &p, None, p.missing);
            }
            let what = if row.action == "replace" { "replaced" } else { "copied" };
            // What of the original did not travel, as the first attempt says it (a line without
            // the word stays plainly done: a copy keeps its original).
            if self.plan.mode != "move"
                && let Some(note) = p.missing
            {
                return Ok(Out::DoneNote(what, note));
            }
            return Ok(Out::Done(what));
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
        // Kept online only: copied only when the plan says so (its cloud client then brings it).
        if si.placeholder() && !self.plan.download {
            return Ok(Out::NotDone("online_only", None));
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
        // A move on one drive: the file goes by a rename, as the window's does (nothing copied).
        if self.try_rename(i)
            && let Some(out) = self.rename_into(i, dfolder, &target, replace)?
        {
            return Ok(out);
        }
        // The rename may have let the source's folder go: the destination folder is still held.
        let dfolder = match self.dest_folder(&l.tdir) {
            Ok(h) => h,
            Err(o) => return self.open_out(o),
        };
        // The temporary file: its name in the journal first, then made new by the folder's handle;
        // for an encrypted source, made encrypted for this user (as the window's copy makes it), so its
        // bytes never sit at the destination in the clear.
        let encrypted = si.attrs & A_ENCRYPTED != 0;
        let tname = format!(".vibecopy-{}-{}.part", self.run, random_hex());
        self.put(Ev::Temp { row: i as u32, name: tname.clone() })?;
        dev_pause("after_temp_record");
        let temp = match nt_open_as(dfolder, &units(OsStr::new(&tname)), GENERIC_WRITE | DELETE | READ_ATTRS | WRITE_ATTRS | SYNC, 1, FILE_CREATE, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS, if encrypted { A_ENCRYPTED } else { A_NORMAL }) {
            Ok(h) => h,
            Err(s) => {
                self.put(Ev::Gone { row: i as u32, name: tname })?;
                // ERROR_ENCRYPTION_FAILED and its kin: the destination cannot keep it encrypted (the
                // window's copy fails there too).
                if encrypted && matches!(dos(s), 1 | 50 | 87 | 124 | 6000 | 6002 | 6005 | 6006) {
                    return Ok(Out::NotDone("encrypted", Some("the destination cannot keep it encrypted".into())));
                }
                return Ok(not_done_io(&status_io(s)));
            }
        };
        if encrypted && info(raw(&temp)).is_ok_and(|t| t.attrs & A_ENCRYPTED == 0) {
            let _ = guard::delete_by_handle(&temp, true);
            drop(temp);
            self.put(Ev::Gone { row: i as u32, name: tname })?;
            return Ok(Out::NotDone("encrypted", Some("the destination cannot keep it encrypted".into())));
        }
        let temp_id = identity(raw(&temp));
        self.put(Ev::Made { row: i as u32, name: tname.clone(), id: temp_id.map(comp::id_text).unwrap_or_default() })?;
        dev_pause("after_temp");
        let copied = self.copy_into(&look, &si, &temp);
        let fail = |w: &mut Work, out: Out| -> Result<Out, Fatal> {
            let _ = guard::delete_by_handle(&temp, true);
            w.put(Ev::Gone { row: i as u32, name: tname.clone() })?;
            Ok(out)
        };
        let missing = match copied {
            Ok(m) => m,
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
            match self.hash_both(&look, &temp, si.size, si.placeholder()) {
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
        } else if self.plan.mode == "move"
            && let Err(e) = flush_temp(&temp)
        {
            // A move deletes the original once the copy is placed: the copy's bytes go to the
            // drive first, Verify or not (Verify's hash flushed it already).
            let r = fail(self, not_done_io(&e));
            drop(temp);
            return r;
        }
        // The source once more: changed while it was read (or hashed)? A file its cloud client just
        // brought down may have a new change time (its data was written in): size, modified time
        // and identity then.
        match info(raw(&look)) {
            Ok(now) if now.stamp() == si.stamp() || (si.placeholder() && (now.size, now.mtime, now.id) == (si.size, si.mtime, si.id)) => {}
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
        let placed = if replace { self.replace_target(&temp, dfolder, &target, &row, (dfolder, &units(OsStr::new(&tname)))) } else { rename_by(raw(&temp), dfolder, &target, false).map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists { Out::NotDone("changed", Some("something of that name is there now".into())) } else { not_done_io(&e) }) };
        if let Err(out) = placed {
            let r = fail(self, out);
            drop(temp);
            return r;
        }
        // Its identity at its final name, by the same handle (`Ev::Placed::at`): on FAT and exFAT
        // the rename moved it (an id there names the entry's place).
        let at = identity(raw(&temp)).map(comp::id_text);
        drop(temp);
        let id = comp::id_text(ti.id.or(temp_id).unwrap_or_default());
        // The original as it was read, into the placed line: a move deletes it later only when it is
        // still exactly that.
        let src = si.id.map(|sid| SrcStamp { id: comp::id_text(sid), size: si.size, mtime: si.mtime, ctime: si.ctime });
        let rec = PlacedRec { id: id.clone(), size: ti.size, mtime: ti.mtime, replaced: replace, src: src.clone(), at: at.clone(), missing };
        self.put(Ev::Placed { row: i as u32, id, size: ti.size, mtime: ti.mtime, replaced: replace, src, at, missing: missing.map(str::to_string) })?;
        dev_pause("after_place");
        if self.plan.mode == "move" {
            return self.finish_move(i, &rec, Some((look, si, hashed)), missing);
        }
        if let Some(note) = missing {
            return Ok(Out::DoneNote(if replace { "replaced" } else { "copied" }, note));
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
                // The plan's file by identity (on a server that gave none, then and now: by size and
                // time alone), size and time.
                let want = row.there_id.as_deref().and_then(parse_id);
                let there = row.there.as_ref();
                if i.is_dir() || i.id != want || there.is_none_or(|t| t.size != i.size || t.mtime != i.mtime) {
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
    /// that name (its link count went down; a file with another hard link keeps that one): else
    /// another file took the name between the check and the rename (it was renamed away and
    /// something else put there), the row is `changed` and the copy is taken back to `back` (its
    /// temporary name; a renamed original to its own folder and name). Where the file system has no
    /// POSIX rename (a share, FAT), the hold is let go and the classic replace runs: that moment is
    /// not covered.
    fn replace_target(&self, temp: &OwnedHandle, folder: HANDLE, target: &[u16], row: &crate::companion::PlanRow, back: (HANDLE, &[u16])) -> Result<(), Out> {
        const READ_DATA: u32 = 0x1;
        let held = match nt_open(folder, target, READ_DATA | READ_ATTRS | SYNC, SHARE_READ_DELETE, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS) {
            Ok(h) => h,
            Err(ST_SHARING) => return Err(Out::NotDone("in_use", Some("the file it would replace is open for writing".into()))),
            Err(ST_NAME_NOT_FOUND) => return Err(Out::NotDone("changed", Some("the file it would replace is gone".into()))),
            Err(s) => return Err(not_done_io(&status_io(s))),
        };
        let i = info(raw(&held)).map_err(|e| not_done_io(&e))?;
        let want = row.there_id.as_deref().and_then(parse_id);
        if i.is_link() || i.id != want || row.there.as_ref().is_none_or(|t| t.size != i.size || t.mtime != i.mtime) {
            return Err(Out::NotDone("changed", Some("the file there is not the one the plan saw".into())));
        }
        match replace_by(raw(temp), folder, target) {
            Ok(()) => {
                if info(raw(&held)).is_ok_and(|now| now.links < i.links) {
                    return Ok(());
                }
                // Another file had taken the name: the copy goes back (the caller removes a
                // temporary copy; a renamed original is back in its own place).
                let _ = rename_by(raw(temp), back.0, back.1, false);
                Err(Out::NotDone("changed", Some("another file took the name while it was being replaced".into())))
            }
            Err(e) if matches!(e.raw_os_error(), Some(1 | 50 | 87 | 124)) => {
                // No read-only-ignoring replace there (FAT, exFAT, older servers): the planned
                // file's read-only mark is cleared through a second handle on it (never a lookup by
                // name), as the window's copy clears it, and set back when the replace still fails.
                let cleared = i.attrs & A_READONLY != 0
                    && reopen(raw(&held), READ_ATTRS | WRITE_ATTRS | SYNC, SHARE_ALL, OPEN_REPARSE).is_ok_and(|w| set_basic(w.as_raw_handle() as HANDLE, 0, i.attrs & !A_READONLY & KEEP_FILE).is_ok());
                // The classic replace refuses while any handle is open on the old file: let go, and
                // the file found again only when the replace failed.
                drop(held);
                let r = rename_by(raw(temp), folder, target, true);
                if r.is_err() && cleared {
                    // The very file that was cleared (identity, size, time): its mark back.
                    if let Ok(h) = nt_open(folder, target, READ_ATTRS | WRITE_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS)
                        && info(raw(&h)).is_ok_and(|now| !now.is_link() && now.id == i.id && now.size == i.size && now.mtime == i.mtime)
                    {
                        let _ = set_basic(raw(&h), 0, i.attrs & KEEP_FILE);
                    }
                }
                r.map_err(|e| not_done_io(&e))
            }
            Err(e) => Err(not_done_io(&e)),
        }
    }

    /// The source's bytes, then its named streams, its extended attributes, then its attributes and
    /// modified time, into the temporary file; a stop asked between chunks (the time limit acts
    /// only between files: a file once begun is finished). Ok(Some(note)): every byte is
    /// there but the destination could not keep its named streams (`streams_not_copied`, as
    /// the window's copy drops them onto FAT or a share without streams) or its extended attributes
    /// (`ea_not_copied`). A file kept online only (the plan downloads it) is read through a second
    /// handle on that same file opened WITHOUT the reparse-point flag, so its cloud client brings the
    /// data down; the file itself cannot change under it (the handle is on that very file).
    fn copy_into(&mut self, look: &OwnedHandle, si: &Info, temp: &OwnedHandle) -> Result<Missing, Out> {
        let as_itself = if si.placeholder() { 0 } else { 0x0020_0000 /* OPEN_REPARSE_POINT */ };
        let mut src = reopen(raw(look), GENERIC_READ, SHARE_ALL, 0x0800_0000 /* SEQUENTIAL_SCAN */ | as_itself).map_err(|e| match e.raw_os_error() {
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
        let mut streams_kept = true;
        for (name, _) in names {
            let s = nt_open(src.as_raw_handle() as HANDLE, &name, GENERIC_READ | SYNC, SHARE_ALL, FILE_OPEN, NON_DIRECTORY_FILE | SYNCHRONOUS).map_err(|s| not_done_io(&status_io(s)))?;
            // Shared every way: the temporary file is open with delete access, and NTFS weighs a
            // stream's open against the whole file's delete sharing.
            let d = match nt_open(raw(temp), &name, GENERIC_WRITE | SYNC, SHARE_ALL, FILE_CREATE, NON_DIRECTORY_FILE | SYNCHRONOUS) {
                Ok(d) => d,
                // A file system without named streams (FAT, exFAT, many NAS shares): the copy goes
                // without them, as the window's copy does there, and says so.
                Err(s) if matches!(dos(s), 1 | 50 | 87 | 123 | 124 | 282) => {
                    streams_kept = false;
                    break;
                }
                Err(s) => return Err(not_done_io(&status_io(s))),
            };
            let (mut sf, mut df) = (std::fs::File::from(s), std::fs::File::from(d));
            std::io::copy(&mut sf, &mut df).map_err(|e| write_out(&e))?;
        }
        // Extended attributes (WSL keeps Linux permissions there), as the window's engine carries
        // them, through the two handles; checked present on the copy.
        let eas = copy_eas(src.as_raw_handle() as HANDLE, raw(temp));
        set_basic(raw(temp), si.mtime, si.attrs & KEEP_FILE).map_err(|e| not_done_io(&e))?;
        Ok(if !eas {
            Some("ea_not_copied")
        } else if !streams_kept {
            Some("streams_not_copied")
        } else {
            None
        })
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
    /// window) and of the copy (flushed, opened again from its handle past the cache at every size):
    /// Some(same), or None when a stop ended it.
    fn hash_both(&mut self, look: &OwnedHandle, temp: &OwnedHandle, size: u64, cloud: bool) -> std::io::Result<Option<bool>> {
        flush_temp(temp)?;
        self.hash_pair(raw(look), SHARE_ALL, size, raw(temp), SHARE_ALL, cloud)
    }

    /// SHA-256 of two open files, each read through a handle opened again from its own (the first
    /// past the cache when big, the second always: what is on the drive); a stop ends it (None).
    /// `cloud`: the first is a file kept online only, read as `copy_into` reads it.
    fn hash_pair(&mut self, a: HANDLE, a_share: u32, size: u64, b: HANDLE, b_share: u32, cloud: bool) -> std::io::Result<Option<bool>> {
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
        let s = reopen(a, GENERIC_READ, a_share, SEQUENTIAL | big | if cloud { 0 } else { 0x0020_0000 })?;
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
    /// rule says so (`move_::may_delete_source`), never on an assumption:
    /// - the copy at the target must still be the one placed (identity, size, time);
    /// - the original, opened for deleting it and held against writers, must still be exactly the
    ///   file the copy read: identity, size, modified AND change time as the placed line recorded
    ///   them (or as this attempt read them); a placed line without that stamp (one recovered after
    ///   a kill) never lets an original go;
    /// - with verify on, an original not hashed in this attempt (a resume) is hashed again against
    ///   the copy in place, through those held handles;
    /// - its extended attributes and named streams were carried over (else `ea_not_copied`,
    ///   `streams_not_copied`): as this attempt's copy or the placed line says, and on a resume
    ///   whose line does not say so, looked at again on the original and the copy.
    ///
    /// Anything short of that keeps the original (`source_kept`, with the reason).
    fn finish_move(&mut self, i: usize, placed: &PlacedRec, read: Option<(OwnedHandle, Info, Option<bool>)>, missing: Missing) -> Result<Out, Fatal> {
        const READ_DATA: u32 = 0x1;
        if let Some(note) = missing {
            return Ok(Out::DoneNote("source_kept", note));
        }
        let resumed = read.is_none();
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
        // (A server that gives no ids: the placed line holds zeros, as `id_text` of none.)
        if !info(raw(&copy)).is_ok_and(|t| !t.is_link() && comp::id_text(t.id.unwrap_or_default()) == placed.now_id() && t.size == placed.size && t.mtime == placed.mtime) {
            return Ok(Out::DoneNote("source_kept", "copy_changed"));
        }
        let (sfolder, sname) = match self.source_folder(i) {
            Ok(x) => x,
            Err(Open::Root(w)) => return Err(Fatal(root_failure(w))),
            Err(_) => return Ok(Out::DoneNote("source_kept", "changed")),
        };
        // The original as the copy read it: this attempt's read, else the placed line's stamp.
        // A file its cloud client brought down for this copy may have a new change time (its data
        // was written in): that one is compared by identity, size and modified time.
        let (stamp, hashed_then, cloud) = match read {
            Some((look, si, hashed)) => {
                drop(look);
                (Some(si.stamp()), Some(hashed), si.placeholder())
            }
            None => (placed.src.as_ref().and_then(|s| parse_id(&s.id).map(|id| (s.size, s.mtime, s.ctime, Some(id)))), None, false),
        };
        dev_pause("before_source_delete");
        let del = match nt_open(sfolder, &units(&sname), DELETE | READ_DATA | READ_ATTRS | SYNC, SHARE_READ_DELETE, FILE_OPEN, NON_DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS) {
            Ok(h) => h,
            Err(ST_SHARING) => return Ok(Out::DoneNote("source_kept", "in_use")),
            Err(_) => return Ok(Out::DoneNote("source_kept", "changed")),
        };
        let Ok(now) = info(raw(&del)) else { return Ok(Out::DoneNote("source_kept", "changed")) };
        let want_id = row.id.as_deref().and_then(parse_id);
        // No reparse point goes but a cloud file (OneDrive's and every cloud-files provider's tag,
        // or a placeholder): a link, an App Execution Alias or any other tag whose data is not the
        // file's own bytes is kept.
        let reparse_ok = now.attrs & A_REPARSE == 0 || cloud_tag(now.tag) || (now.placeholder() && !now.is_link());
        let same_stamp = stamp.is_some_and(|s| now.stamp() == s || (cloud && (now.size, now.mtime, now.id) == (s.0, s.1, s.3)));
        let unchanged = same_stamp && reparse_ok && now.size == row.size && now.mtime == row.mtime && (want_id.is_none() || now.id == want_id);
        if !unchanged {
            return Ok(Out::DoneNote("source_kept", "changed"));
        }
        // A resume: a placed line without a note (every line 0.2.5 wrote, or one where everything
        // travelled) cannot say whether the streams and extended attributes arrived; the copy in
        // place must have the original's.
        if resumed && let Some(note) = extra_missing(raw(&del), raw(&copy)) {
            return Ok(Out::DoneNote("source_kept", note));
        }
        let hashed = match hashed_then {
            Some(h) => h,
            // A resume: the original hashed again against the copy in place.
            None if self.verify => match self.hash_pair(raw(&del), SHARE_READ_DELETE, now.size, raw(&copy), SHARE_READ_DELETE, now.placeholder()) {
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
        if guard::delete_by_handle(&del, true).is_err() {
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
                if root.gone {
                    return Ok(());
                }
                let Some(parent) = root.checked.parent() else { return Ok(()) };
                let Ok(r) = reach(self.svc, &root.checked) else { return Ok(()) };
                let Some(name) = r.last_name() else { return Ok(()) };
                drop(r);
                let Ok(pr) = reach(self.svc, &parent) else { return Ok(()) };
                if !pr.is_folder() {
                    return Ok(());
                }
                drop_empty_folder(pr.folder_raw(), &name, want)
            }
            SrcAt::In { dir, name } => {
                let Ok(f) = root.open(self.svc, dir) else { return Ok(()) };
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
/// identity given (not on FAT or exFAT, where an identity is a place: `ids_are_places`): opened as
/// itself for deleting, marked deleted on its handle (a folder with anything in it refuses the mark).
fn drop_empty_folder(parent: HANDLE, name: &OsStr, want: Option<(u64, [u8; 16])>) -> bool {
    let Ok(h) = nt_open(parent, &units(name), DELETE | LIST | READ_ATTRS | SYNC, SHARE_ALL, FILE_OPEN, DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS) else { return false };
    let Ok(i) = info(raw(&h)) else { return false };
    if i.attrs & A_REPARSE != 0 || !i.is_dir() || (want.is_some() && i.id != want && !ids_are_places(raw(&h))) || !guard_empty(raw(&h)) {
        return false;
    }
    guard::delete_by_handle(&h, true).is_ok()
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

/// One entry of a folder as `list_all` reads it.
struct Entry {
    name: OsString,
    dir: bool,
    /// A name surrogate: symbolic link, junction, mount point.
    link: bool,
    /// Its file id as the plan's listing reads it (128-bit where the file system has it).
    id: [u8; 16],
    size: u64,
    mtime: u64,
}

/// Every entry of the open folder (no `.`, `..`), read through its handle as the plan's listing
/// reads it (`FileIdExtdDirectoryInfo`, else `FileIdBothDirectoryInfo`). None when it cannot be
/// listed, or holds more than 1 000 000 entries.
fn list_all(h: HANDLE) -> Option<Vec<Entry>> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ID_BOTH_DIR_INFO, FILE_ID_EXTD_DIR_INFO, FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo, FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo, GetFileInformationByHandleEx};
    let mut out = Vec::new();
    let mut buf = vec![0u64; 8 * 1024];
    let (mut extd, mut first) = (true, true);
    loop {
        let class = match (extd, first) {
            (true, true) => FileIdExtdDirectoryRestartInfo,
            (true, false) => FileIdExtdDirectoryInfo,
            (false, true) => FileIdBothDirectoryRestartInfo,
            (false, false) => FileIdBothDirectoryInfo,
        };
        // SAFETY: an open folder handle (listing access) and an 8-byte aligned buffer of the size given.
        if unsafe { GetFileInformationByHandleEx(h, class, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32) } == 0 {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(18) => return Some(out),
                Some(87 | 50 | 124) if extd && first => {
                    extd = false;
                    continue;
                }
                _ => return None,
            }
        }
        first = false;
        let base = buf.as_ptr() as *const u8;
        let mut at = 0usize;
        loop {
            let (next, attrs, size, written, name_at, name_len, tag, id) = if extd {
                // SAFETY: Windows filled whole entries from `base`; each says where the next is.
                let e = unsafe { std::ptr::read_unaligned(base.add(at) as *const FILE_ID_EXTD_DIR_INFO) };
                (e.NextEntryOffset as usize, e.FileAttributes, e.EndOfFile, e.LastWriteTime, std::mem::offset_of!(FILE_ID_EXTD_DIR_INFO, FileName), e.FileNameLength as usize / 2, e.ReparsePointTag, e.FileId.Identifier)
            } else {
                // SAFETY: as above.
                let e = unsafe { std::ptr::read_unaligned(base.add(at) as *const FILE_ID_BOTH_DIR_INFO) };
                let mut id = [0u8; 16];
                id[..8].copy_from_slice(&e.FileId.to_le_bytes());
                // For a reparse point the listing's EaSize holds its tag.
                (e.NextEntryOffset as usize, e.FileAttributes, e.EndOfFile, e.LastWriteTime, std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName), e.FileNameLength as usize / 2, e.EaSize, id)
            };
            // SAFETY: the entry's name inside the buffer.
            let name = unsafe { std::slice::from_raw_parts(base.add(at + name_at) as *const u16, name_len) };
            if name != [46] && name != [46, 46] {
                let dir = attrs & A_DIRECTORY != 0;
                out.push(Entry { name: OsString::from_wide(name), dir, link: attrs & A_REPARSE != 0 && tag & SURROGATE != 0, id, size: if dir { 0 } else { size.max(0) as u64 }, mtime: written.max(0) as u64 });
                if out.len() > 1_000_000 {
                    return None;
                }
            }
            if next == 0 {
                break;
            }
            at += next;
        }
    }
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
        "network" => Failure::refused("The destination or a source is reached through a link onto another machine now, so the run stopped there.", "link"),
        "device" => Failure::refused("The destination or a source is on a drive the command line cannot open folder by folder now, so the run stopped there.", "device"),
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
                if s.renamed {
                    c.renamed += 1;
                }
                match a {
                    // A folder a rename put in place was not made.
                    Ask::Make if s.renamed => {}
                    // Put into the folder another source's row of this run had made there.
                    Ask::Make if s.dir.is_none() => c.merged += 1,
                    Ask::Make => c.made += 1,
                    Ask::Merge => c.merged += 1,
                    Ask::Replace => c.replaced += 1,
                    _ => c.copied += 1,
                }
                if !l.dir && matches!(a, Ask::Copy | Ask::Replace | Ask::KeepBoth) {
                    // A rename writes no bytes.
                    if !s.renamed {
                        c.bytes += plan.rows[i].size;
                    }
                    if plan.mode == "move" {
                        if s.gone() {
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
        "rows": c.rows, "done": c.done, "copied": c.copied, "replaced": c.replaced, "made": c.made, "merged": c.merged, "renamed": c.renamed,
        "moved": c.moved, "source_kept": c.source_kept, "skipped": c.skipped, "not_done": c.not_done, "changed": c.changed, "left": c.left,
    }
}

/// Why a run cannot be undone (None: it can): from the plan's mode and rule (undo itself passes the
/// plan's, re-loaded and compared with the head; history shows the head's) and the run's state.
pub(crate) fn undo_why(mode: &str, if_exists: &str, state: &str, replaces: bool) -> Option<&'static str> {
    if mode == "move" {
        Some("move_run")
    } else if replaces || matches!(if_exists, "overwrite" | "overwrite-older") {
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
            v.push(("source_deleted", J::from(st[i].gone())));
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

fn plural_rows(n: u64) -> String {
    crate::format::plural(n, "item", "items")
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
    s.push_str(&format!("{} {verb} ({} written)", crate::format::files(files), b(c.bytes)));
    if c.renamed > 0 {
        s.push_str(&format!(", {} put in place by a rename on the same drive", plural_rows(c.renamed)));
    }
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

/// Whether a plan can replace files: its rule, or a row it decided to replace (its own answer).
pub(crate) fn plan_replaces(plan: &PlanFile) -> bool {
    matches!(plan.if_exists.as_str(), "overwrite" | "overwrite-older") || plan.rows.iter().any(|r| r.action == "replace")
}

#[allow(clippy::too_many_arguments)]
fn result_doc(h: &Head, plan: &PlanFile, laid: &[Laid], st: &[RowState], limit: usize, halted: Option<Halt>, cleaned: (u64, u64, u64), dest_made: u64) -> (J, Option<Failure>) {
    let c = counts(plan, laid, st);
    let (items, total) = rows_j(plan, laid, st, limit);
    let undo = undo_why(&plan.mode, &plan.if_exists, &h.state, plan_replaces(plan));
    let result = J::result(
        run_summary(h, &c, halted),
        vec![
            ("run", J::from(h.id.as_str())),
            ("plan", J::from(h.plan.as_str())),
            ("state", J::from(h.state.as_str())),
            ("mode", J::from(h.mode.as_str())),
            ("verify", J::from(h.verify)),
            ("dest", comp::path_j(&crate::paths::short(&h.dest))),
            ("dest_made", J::from(dest_made)),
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
    } else if h.mode == "move" && c.source_kept > 0 {
        // A move whose copies are all in place but whose originals are not all gone is not the
        // move that was asked for: said as the window says it (failed there), never exit 0.
        // Resume is named only when a retry can let one of them go.
        let retry = if any_kept_may_pass(&h.mode, laid, st) { " Once the reason has passed, resume with --retry-failed tries them again (not one kept because its extended attributes or streams did not travel)." } else { "" };
        Some(Failure::new("partial", format!("Every copy is in place, but some originals were kept, so the move is not complete (result.items says which and why, in each row's note). Nothing was lost.{retry}")).with_state("originals_kept"))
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
    /// `--move` given on apply's (or resume's) own line: optional (the plan's mode decides),
    /// refused for a plan that copies.
    pub mv: bool,
}

/// The plan of this id read from the plans folder held as itself: format 3, this app, at most 30
/// days old; its rows laid out.
fn load_plan(svc: &Services, id: &str) -> Result<(PlanFile, Vec<Laid>, OwnFolder), Failure> {
    load_plan_hashed(svc, id).map(|(plan, laid, p, _)| (plan, laid, p))
}

/// `load_plan`, and in a shell that is elevated (or cannot tell) the SHA-256 of the very bytes read,
/// parsed and handed on (the plan file is read once; `after_read` hears it): what the
/// administrators-only record is compared with (`plan_bound`, `use_plan_binding`, `run_record_of`).
fn load_plan_hashed(svc: &Services, id: &str) -> Result<(PlanFile, Vec<Laid>, OwnFolder, Option<String>), Failure> {
    let p = plans(svc).map_err(|f| if f.code == "not_found" { Failure::new("not_found", "There is no such plan (plan saves them; they are kept 30 days).").with_value(OsStr::new(id)) } else { f })?;
    let bytes = p.read_capped(&format!("{id}.json"), PLAN_CAP).map_err(|e| match e {
        guard::ReadRefusal::Missing => Failure::new("not_found", "There is no such plan (plan saves them; they are kept 30 days).").with_value(OsStr::new(id)),
        guard::ReadRefusal::TooBig => Failure::new("io", "The plan file is larger than VibeCopy reads.").with_state("damaged"),
        guard::ReadRefusal::Io(e) => Failure::new("io", "The plan file could not be read.").with_detail(core::os_words(&e)),
        other => Failure::refused("The plan file is not a regular file VibeCopy made, so it was not read.", other.word()),
    })?;
    (svc.after_read)("plan");
    let sha = if cs::bound_shell(svc.elevated) { cs::sha_hex(&bytes) } else { None };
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
    Ok((plan, laid, p, sha))
}

// ---------- the elevated-shell rule: binding and proving with the administrators-only record ----------

/// The administrators-only record may be used (`store_untrusted` otherwise).
fn store_trusted(svc: &Services) -> Result<(), Failure> {
    svc.store.trusted().map_err(|w| Failure::refused("This shell is elevated and VibeCopy's administrators-only record is not admin-only (its owner, or who may read or write it), so nothing was done.", w))
}

/// An elevated `plan`'s binding, written before its file is saved: the SHA-256 of the exact bytes
/// about to be saved (hashed here, in memory) and the time, as `plan-<id>`.
pub(crate) fn bind_plan(svc: &Services, id: &str, body: &[u8], made: i64) -> Result<(), Failure> {
    store_trusted(svc).map_err(|f| Failure { message: "This shell is elevated and VibeCopy's administrators-only record is not admin-only (its owner, or who may read or write it), so the plan was not saved.".into(), ..f })?;
    let sha = cs::sha_hex(body).ok_or_else(|| Failure::new("internal", comp::INTERNAL))?;
    svc.store.put(&cs::plan_record(id), &cs::plan_binding(&sha, made)).map_err(|e| Failure::new("io", "This shell is elevated and the plan's binding could not be written to VibeCopy's administrators-only record, so the plan was not saved.").with_detail(core::os_words(&std::io::Error::from_raw_os_error(e as i32))))
}

fn unbound() -> Failure {
    Failure::refused("This shell is elevated and that plan is not one an elevated plan bound (it was made without administrator rights, or its file changed since), so nothing was done: make the plan again from this elevated shell.", cs::PLAN_UNBOUND)
}

/// An elevated apply's first look: the plan's binding names the very bytes read (`plan_unbound`).
fn plan_bound(svc: &Services, id: &str, sha: Option<&str>) -> Result<(), Failure> {
    store_trusted(svc)?;
    match (cs::bound_sha(svc.store.get(&cs::plan_record(id))), sha) {
        (Some(b), Some(s)) if b == s => Ok(()),
        _ => Err(unbound()),
    }
}

/// An elevated apply, every check passed and nothing changed yet: the plan's binding used up (a
/// plan is applied once), then the run's record written (the plan's hash, a fresh journal key, the
/// time, its state `running`); its key tags every journal line the elevated commands write for the
/// run.
fn use_plan_binding(svc: &Services, plan_id: &str, sha: Option<&str>, run: &str) -> Result<RunRecord, Failure> {
    store_trusted(svc)?;
    let sha = sha.ok_or_else(unbound)?;
    if cs::bound_sha(svc.store.take(&cs::plan_record(plan_id))).as_deref() != Some(sha) {
        return Err(unbound());
    }
    let key = cs::new_key().ok_or_else(|| Failure::new("internal", comp::INTERNAL))?;
    let rec = RunRecord { plan_sha: sha.to_string(), key, state: "running".into(), made: (svc.now_ms)() };
    svc.store.put(&cs::run_record(run), &rec.text()).map_err(|e| Failure::new("io", "This shell is elevated and the run's record could not be written to VibeCopy's administrators-only record, so nothing was copied.").with_detail(core::os_words(&std::io::Error::from_raw_os_error(e as i32))))?;
    Ok(rec)
}

/// The state an elevated command leaves a recorded run in, kept in its record: an
/// elevated resume, discard or undo goes by this state, never by the run's head file (which any
/// program of the account can rewrite: a done or partly undone run flipped back to paused would
/// otherwise be carried on).
fn record_state(svc: &Services, run: &str, rec: &mut RunRecord, state: &str) -> Result<(), Failure> {
    rec.state = state.to_string();
    svc.store.put(&cs::run_record(run), &rec.text()).map_err(|e| Failure::new("io", "This shell is elevated and the run's state could not be written to VibeCopy's administrators-only record.").with_detail(core::os_words(&std::io::Error::from_raw_os_error(e as i32))))
}

/// The state an elevated command goes by: the record's, or the head's unelevated.
fn trusted_state<'a>(head: &'a Head, rec: Option<&'a RunRecord>) -> &'a str {
    rec.map_or(head.state.as_str(), |r| r.state.as_str())
}

/// An elevated resume, discard or undo: the run's record an elevated apply wrote (`no_record`).
fn run_record_of(svc: &Services, run: &str) -> Result<RunRecord, Failure> {
    store_trusted(svc)?;
    svc.store.get(&cs::run_record(run)).and_then(|t| RunRecord::parse(&t)).ok_or_else(|| Failure::refused("This shell is elevated and that run has no record an elevated apply left (it was started without administrator rights, or its record is gone), so nothing was done: carry it on from a shell without administrator rights.", cs::NO_RECORD))
}

/// The run's plan, read for an elevated resume, discard or undo, is the one its record names.
fn same_plan_bytes(rec: &RunRecord, sha: Option<&str>) -> Result<(), Failure> {
    if sha == Some(rec.plan_sha.as_str()) {
        Ok(())
    } else {
        Err(Failure::refused("This shell is elevated and the run's plan file is not the one its elevated apply started from, so nothing was done.", cs::PLAN_UNBOUND))
    }
}

/// The run's record dropped once the run is discarded or undone (an elevated command did it).
fn forget_run(svc: &Services, run: &str) {
    if cs::bound_shell(svc.elevated) && svc.store.trusted().is_ok() {
        let _ = svc.store.take(&cs::run_record(run));
    }
}

/// The plan's mode decides (the plan binds it, in its digest; the owner's direction 2026-11-25:
/// a move need not be said twice). `--move` on apply's or resume's own line for a plan that copies
/// is a contradiction: refused.
fn same_mode(plan: &PlanFile, a: &Want) -> Result<(), Failure> {
    match (plan.mode.as_str(), a.mv) {
        ("copy", true) => Err(Failure::refused("This plan copies; --move was given, so nothing was done.", "mode_mismatch")),
        _ => Ok(()),
    }
}

/// Whether the plan's destination is on another machine (a share, or a drive letter mapped to one
/// now): there a file system may give no ids, and rows are proved by size and time instead.
fn dest_on_server(svc: &Services, plan: &PlanFile) -> bool {
    let text = plan.dest_base.as_deref().unwrap_or(&plan.dest);
    guard::check_path(&comp::plain_form(text), &svc.cwd, &plan_places(svc, plan)).is_ok_and(|c| (svc.net)(&c).is_some())
}

/// What each conflict row's action must be, re-derived from the plan's own facts (the rule, the
/// source's size and time, the file that was there) by the engine's `conflict::decide`; a row with
/// no file there is a copy (or a twin kept beside); a skip only for a link or VibeCopy's own
/// folders, or by the rule; a replace only under `overwrite`/`overwrite-older`. A plan whose rows
/// say otherwise was edited (`plan_damaged`). A source row inside VibeCopy's own folders must be
/// skipped (`own`).
fn rows_rederived(plan: &PlanFile, own: &[PathBuf], on_server: bool) -> Result<(), Failure> {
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
        // A row's own answer (--set): one of the three words, only on a row with a file there that
        // its rule would otherwise decide (never on a twin or the file onto itself).
        let answer = match r.answer.as_deref() {
            None => None,
            Some(w) => match comp::choice_of(w) {
                Some(c) if r.there.is_some() && !r.dir && !matches!(note, Some("same_file" | "twin")) => Some(c),
                _ => return Err(damaged(k, "an answer on a row that takes none")),
            },
        };
        // An identity where a file or folder was there: required on this PC's disks; on a server
        // that gives none, size and time stand alone.
        let there_bound = r.there_id.is_some() || on_server;
        let ok = match (r.action.as_str(), r.dir, r.there.as_ref()) {
            ("skip", _, _) if r.link || matches!(note, Some("own_folder")) => true,
            ("make" | "merge", true, None) => r.action == "make" || there_bound,
            ("keep_both", true, None) => note == Some("same_file"),
            ("unreadable" | "blocked" | "unknown" | "not_checked", _, _) => true,
            ("copy", false, None) => true,
            ("keep_both", false, None) => note == Some("twin"),
            // The file onto itself: a copy keeps both, a move skips it. A move plan (or a paused run
            // of one) saved by 0.2.5 kept both there: it still applies as it did then.
            (_, false, Some(_)) if note == Some("same_file") => r.action == "keep_both" || (plan.mode == "move" && r.action == "skip"),
            (_, false, Some(_)) if note == Some("twin") => r.action == "keep_both",
            (a, false, Some(there)) => {
                let want = match crate::conflict::decide(policy, answer, Meta { size: r.size, mtime: r.mtime }, *there) {
                    Action::Ask => "ask",
                    Action::Skip(_) => "skip",
                    Action::Overwrite => "replace",
                    Action::KeepBoth => "keep_both",
                };
                let replace_allowed = matches!(plan.if_exists.as_str(), "overwrite" | "overwrite-older") || answer == Some(crate::conflict::Choice::Overwrite);
                a == want && (a != "replace" || (replace_allowed && there_bound))
            }
            _ => false,
        };
        if !ok {
            return Err(damaged(k, &format!("action {} is not what the rule decides", r.action)));
        }
    }
    Ok(())
}



/// A plan's rows judged as apply takes them: a row still asking (no rule, no answer of its own),
/// rows that cannot be applied, or a plan that says it is not ready, are not_ready.
fn appliable(svc: &Services, plan: &PlanFile, own: &[PathBuf]) -> Result<(), Failure> {
    rows_rederived(plan, own, dest_on_server(svc, plan))?;
    if plan.rows.iter().any(|r| r.action == "ask") || plan.if_exists == "ask" && plan.refusals.iter().any(|r| r == "conflicts") {
        return Err(Failure::refused("Files already at the destination wait for an answer (the plan's refusal conflicts), so nothing was done. Make a new plan with --if-exists, or --set for each file.", "not_ready").with_items(vec![J::from("conflicts")]));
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
    let (plan, _, p, sha) = load_plan_hashed(svc, plan_id)?;
    if cs::bound_shell(svc.elevated) {
        plan_bound(svc, plan_id, sha.as_deref())?;
    }
    same_mode(&plan, &Want { verify: false, limit: 0, retry: false, mv })?;
    appliable(svc, &plan, &comp::own_long(svc))?;
    if p.read_capped(&format!("{plan_id}.applied"), 4096).is_ok() {
        return Err(Failure::refused("This plan was applied already: a plan is applied once (resume or history follow its run). Make a new plan.", "done"));
    }
    Ok(())
}

/// Older versions could record a removal before the head showed that Undo had begun.
/// Never treat the earlier copy result on such a row as proof that the file is still there.
fn check_undo_before_resume(head: &Head, events: &[Ev]) -> Result<(), Failure> {
    if matches!(head.state.as_str(), "undone" | "partly_undone") || events.iter().any(|e| matches!(e, Ev::Undone { .. } | Ev::DestUndone { .. })) {
        return Err(Failure::refused("Undo has already started for that run, so it cannot be resumed.", "undone"));
    }
    Ok(())
}

/// `start resume`'s look: the run (by its id, or the plan's mark) there, resumable, not worked on
/// now; its id and its plan's. A done run only with `--retry-failed` (`retry`), as resume takes it.
pub fn precheck_resume(svc: &Services, which: &str, retry: bool) -> Result<(String, String), Failure> {
    let id = if comp::is_plan_id(which) { run_of_plan(svc, which)? } else { which.to_string() };
    let c = copies(svc, false).map_err(|f| if f.code == "not_found" { Failure::new("not_found", "There is no such copy run (history lists them).").with_value(OsStr::new(which)) } else { f })?;
    let head = read_head(&c, &id)?;
    same_plan_of(&head, which)?;
    let rec = if cs::bound_shell(svc.elevated) { Some(run_record_of(svc, &id)?) } else { None };
    if live(&c, &id) {
        return Err(Failure::new("busy", "Another VibeCopy command is working on this run right now, so nothing was done.").with_state("running"));
    }
    match trusted_state(&head, rec.as_ref()) {
        "running" | "paused" | "partial" => {
            check_undo_before_resume(&head, &[])?;
            // A cut-short Undo from an older version has a journal beyond the last attempt.
            if head.mode == "copy" && journal_names(&c, &id)?.last().is_some_and(|(n, _)| *n > head.attempts) {
                let (events, _) = read_journal_keyed(&c, &id, rec.as_ref().map(|r| &r.key), &|_| {})?;
                check_undo_before_resume(&head, &events)?;
            }
            Ok((id, head.plan))
        }
        // A move 0.2.5 ended with originals kept: only for --retry-failed, as resume itself.
        "done" => match kept_originals(svc, &c, &head, rec.as_ref())? {
            true if retry => Ok((id, head.plan)),
            _ => Err(Failure::refused("That run is done: nothing is left to do.", "done")),
        },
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

/// The destination folders the run writes into, as lock keys: the destination by its path (a
/// destination still to make has nothing else) and by identity, and every folder of the plan it
/// merges into by identity (by its path where the server gives no ids).
fn dest_keys(plan: &PlanFile) -> Vec<String> {
    let mut v = vec![text_key(&plan.dest)];
    v.extend(plan.dest_id.as_deref().and_then(parse_id).map(lock_key));
    for r in plan.rows.iter().filter(|r| r.dir && r.action == "merge") {
        v.push(match r.there_id.as_deref().and_then(parse_id) {
            Some(id) => lock_key(id),
            None => text_key(&plan.dest.join(&r.rel)),
        });
    }
    v
}

/// Sources a move may have renamed or emptied away already, as the journal tells it: one whose top
/// row was renamed (or about to be), or whose file was deleted after its copy.
fn gone_sources(plan: &PlanFile, st: &[RowState]) -> Vec<bool> {
    let mut v = vec![false; plan.sources.len()];
    for (i, r) in plan.rows.iter().enumerate() {
        if r.rel.components().count() == 1
            && let Some(s) = st.get(i)
            && (s.gone() || s.rename_started)
            && let Some(g) = v.get_mut(r.source)
        {
            *g = true;
        }
    }
    v
}

/// The destination's missing folders made (a destination the plan says is not there), each by
/// handle under the one above it, starting at its nearest folder that was there (reached and proved
/// by identity again): a line before each is made and one after, so a kill leaves nothing the next
/// attempt cannot settle. A folder already at a name: this run's when the journal recorded it (the
/// same identity, else the destination changed), adopted when an "about to make" line came before
/// a kill and it is an empty plain folder, else someone else's (taken as the window's
/// `create_dir_all` takes it, never this run's to undo). A link there refuses. Then the
/// destination's identity is known (`proven.dest.id`). Returns how many this run has made in all.
fn make_dest(svc: &Services, log: &mut Log, proven: &mut Proven, chain: &[DestLevel]) -> Result<u64, Failure> {
    let Some(m) = &proven.make else { return Ok(0) };
    let (base_checked, base_id, names) = (m.base.checked.clone(), m.base.id, m.names.clone());
    let given = proven.dest.checked.shown();
    let changed = |why: &str| Failure::new("changed", why.to_string()).with_state("dest_changed").with_path(&given);
    let put = |log: &mut Log, e: Ev| log.put(&e).map_err(|err| Failure::new("io", "The run's journal could not be written, so no destination folder was made.").with_detail(core::os_words(&err)));
    let base = reach(svc, &base_checked).map_err(|r| walk_refusal("destination", &given, r))?;
    if !base.is_folder() || identity(base.folder_raw()) != base_id {
        return Err(changed("The folder the destination is made in is not the folder the plan was made for, so nothing was done."));
    }
    let mut cur: Option<OwnedHandle> = None;
    let mut made = 0u64;
    for (k, name) in names.iter().enumerate() {
        let parent = cur.as_ref().map_or(base.folder_raw(), raw);
        let lv = chain.get(k).cloned().unwrap_or_default();
        let h = match open_child_dir(parent, name) {
            Ok(h) => {
                let id = identity(raw(&h));
                match &lv.id {
                    Some(rec) => {
                        if rec.as_deref().and_then(parse_id) != id {
                            return Err(changed("A destination folder this run made is not that folder any more, so the run stopped there."));
                        }
                        made += u64::from(lv.made);
                    }
                    None => {
                        let ours = lv.mkdir && guard_empty(raw(&h));
                        put(log, Ev::DestDir { level: k as u32, id: id.map(comp::id_text), made: ours })?;
                        made += u64::from(ours);
                    }
                }
                h
            }
            Err(Open::Missing) => {
                put(log, Ev::DestMkdir { level: k as u32 })?;
                dev_pause("after_dest_mkdir_record");
                let h = match nt_open(parent, &units(name), LIST | TRAVERSE | READ_ATTRS | SYNC, SHARE_ALL, FILE_CREATE, DIRECTORY_FILE | OPEN_REPARSE | SYNCHRONOUS) {
                    Ok(h) => h,
                    Err(ST_COLLISION) => return Err(changed("Something took a destination folder's name while it was being made, so the run stopped there.")),
                    Err(s) => return Err(Failure::new("io", "A destination folder could not be made, so nothing was copied.").with_detail(core::os_words(&status_io(s))).with_path(&given)),
                };
                put(log, Ev::DestDir { level: k as u32, id: identity(raw(&h)).map(comp::id_text), made: true })?;
                made += 1;
                h
            }
            Err(Open::Link) => return Err(Failure::refused("A folder of the destination is a link now, which the command line does not follow, so nothing was done.", "link").with_path(&given)),
            Err(Open::NotFolder) => return Err(changed("A file has the name of a destination folder to make, so nothing was done.")),
            Err(Open::Io(e)) => return Err(Failure::new("io", "A destination folder could not be opened, so nothing was copied.").with_detail(core::os_words(&e)).with_path(&given)),
            Err(Open::Root(w)) => return Err(root_failure(w)),
        };
        cur = Some(h);
    }
    proven.dest.id = cur.as_ref().map_or_else(|| identity(base.folder_raw()), |h| identity(raw(h)));
    Ok(made)
}

/// The bytes still to write: every file row not done yet.
fn still_to_write(plan: &PlanFile, laid: &[Laid], st: &[RowState]) -> u64 {
    laid.iter().enumerate().filter(|(i, l)| !l.dir && matches!(l.ask, Ask::Copy | Ask::Replace | Ask::KeepBoth) && !finished(&st[*i])).map(|(i, _)| plan.rows[i].size).sum()
}

/// The free space a run needs: the bytes still to write, less those of a move's files on the
/// destination's own drive, which are renamed into place and write nothing (`comp::by_rename`). A
/// rename that cannot be done is copied instead, and stops like any copy when the disk is full.
fn space_needed(plan: &PlanFile, laid: &[Laid], st: &[RowState]) -> u64 {
    let moves = plan.mode == "move";
    let volumes: Vec<Option<u64>> = plan.source_ids.iter().map(|id| id.as_deref().and_then(parse_id).map(|(serial, _)| serial)).collect();
    laid.iter()
        .enumerate()
        .filter(|(i, l)| !l.dir && matches!(l.ask, Ask::Copy | Ask::Replace | Ask::KeepBoth) && !finished(&st[*i]))
        .filter(|(i, l)| !comp::by_rename(moves, volumes.get(l.source).copied().flatten(), plan.dest_volume, plan.rows[*i].note.as_deref()))
        .map(|(i, _)| plan.rows[i].size)
        .sum()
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
    let (plan, laid, plans_folder, sha) = load_plan_hashed(svc, plan_id)?;
    // The elevated-shell rule: an elevated apply takes only a plan an elevated plan bound, by the
    // very bytes just read (the parsed plan below comes from them; the file is not read again).
    let elevated = cs::bound_shell(svc.elevated);
    if elevated {
        plan_bound(svc, plan_id, sha.as_deref())?;
    }
    same_mode(&plan, a)?;
    appliable(svc, &plan, &comp::own_long(svc))?;
    let mut proven = prove(svc, &plan, &[])?;
    let st = vec![RowState::default(); laid.len()];
    let to_write = still_to_write(&plan, &laid, &st);
    // The free space measured again, on the destination's own volume (or the folder a new one is
    // made in).
    let at = proven.make.as_ref().map_or(&proven.dest, |m| &m.base);
    let r = reach(svc, &at.checked).map_err(|r| walk_refusal("destination", &plan.dest, r))?;
    let free = (svc.free)(&r.space_at(&at.checked)).ok();
    drop(r);
    let need = space_needed(&plan, &laid, &st);
    match free {
        Some(f) if f >= need => {}
        Some(f) => return Err(Failure::refused("There is not enough free space at the destination for what the plan writes, so nothing was done.", "not_enough_space").with_detail(format!("{f} bytes free, {need} to write"))),
        None => return Err(Failure::refused("The free space at the destination cannot be told, so nothing was done.", "space_unknown")),
    }
    // The copies folder made only now, once the plan has passed every check.
    let c = copies(svc, true)?;
    let id = match run_id {
        Some(r) => r.to_string(),
        None => new_run_id(&c, &stamp_now()),
    };
    let run_lock = take_run_lock(&c, &id)?;
    let dest_locks = take_dest_locks(&c, &dest_keys(&plan))?;
    let _locks = Locks { _run: run_lock, _dest: dest_locks };
    if c.read_capped(&format!("{id}.json"), HEAD_CAP).is_ok() {
        return Err(Failure::new("busy", "A run of that id exists already.").with_state("running"));
    }
    // Elevated: the plan's binding used up and the run recorded, before anything is written.
    let record = if elevated { Some(use_plan_binding(svc, plan_id, sha.as_deref(), &id)?) } else { None };
    let key = record.as_ref().map(|r| r.key);
    // The run's head first (so a kill right after it leaves a run resume finds), then the plan's
    // mark, made no-replace, before the first change: a plan is applied once.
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
        replaces: plan_replaces(&plan),
    };
    write_head(&c, &head).map_err(|f| Failure { message: "The run's record could not be written, so nothing was copied.".into(), ..f })?;
    dev_pause("after_head_record");
    if let Err(f) = claim_plan(&plans_folder, &plan, &id) {
        // Not this run's plan to apply: its head goes again (it changed nothing), its record too.
        let _ = guard::delete_at(c.held(), OsStr::new(&format!("{id}.json")));
        forget_run(svc, &id);
        return Err(f);
    }
    dev_pause("after_mark");
    let mut log = Log::keyed(&c, &id, 1, key)?;
    dev_pause("after_head");
    let mut prior = Prior::fresh();
    prior.record = record;
    prior.dest_made = made_or_pause(svc, &c, &mut head, &mut log, &mut proven, &[])?;
    Ok(work(svc, &c, &mut head, &plan, laid, st, &proven, log, a, hooks, prior))
}

/// `make_dest`, and when it fails the run's head says paused (resume tries again), never running.
fn made_or_pause(svc: &Services, c: &OwnFolder, head: &mut Head, log: &mut Log, proven: &mut Proven, chain: &[DestLevel]) -> Result<u64, Failure> {
    make_dest(svc, log, proven, chain).inspect_err(|_| {
        head.state = "paused".into();
        head.owner = None;
        head.updated = (svc.now_ms)();
        let _ = write_head(c, head);
    })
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
    /// Destination folders this run has made (`make_dest`).
    dest_made: u64,
    /// The run's admin-only record (an elevated command on a recorded run): the state it ends in
    /// is written there before the head (`record_state`).
    record: Option<RunRecord>,
}

impl Prior {
    fn fresh() -> Prior {
        Prior { named: HashSet::new(), refused: 0, sweep: false, dest_made: 0, record: None }
    }

    fn of(evs: &[Ev], refused: u64) -> Prior {
        let named = evs.iter().filter_map(|e| if let Ev::Temp { name, .. } | Ev::Made { name, .. } | Ev::Gone { name, .. } = e { Some(name.clone()) } else { None }).collect();
        Prior { named, refused, sweep: true, dest_made: 0, record: None }
    }
}

/// `resume <plan id>` finds its run through the plan's mark (a file of the user's own
/// folder): the run's head must name that very plan, else the mark points elsewhere (`run_damaged`).
/// (Elevated, the run's record then binds that plan's bytes: `same_plan_bytes`.)
fn same_plan_of(head: &Head, which: &str) -> Result<(), Failure> {
    if comp::is_plan_id(which) && head.plan != which {
        return Err(Failure::refused("The plan's mark names a run of another plan (one of them was edited), so nothing was done.", "run_damaged"));
    }
    Ok(())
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
    same_plan_of(&head, which)?;
    // The elevated-shell rule: an elevated resume carries on only a run an elevated apply recorded,
    // in the state its record keeps, never the head's word.
    let mut rec = if cs::bound_shell(svc.elevated) { Some(run_record_of(svc, &id)?) } else { None };
    let state = trusted_state(&head, rec.as_ref()).to_string();
    match state.as_str() {
        // A done move with originals kept goes on to its journal (read once, below), which says
        // whether a retry can let one go.
        // Without its plan a done move's kept originals cannot be tried again (done_plan_gone).
        "done" if !(a.retry && kept_any(&head)) => return Err(if kept_any(&head) && load_plan(svc, &head.plan).is_err() { done_plan_gone() } else { Failure::refused("That run is done: nothing is left to do.", "done") }),
        "discarded" | "undone" | "partly_undone" => return Err(Failure::refused("That run was discarded or undone, so it is not resumed.", if state == "discarded" { "discarded" } else { "undone" })),
        "partial" if !a.retry => return Err(Failure::refused("That run ended with rows not done or originals kept, and nothing left to do; --retry-failed tries those again.", "partial")),
        _ => {}
    }
    let (plan, laid, plans_folder, sha) = load_plan_hashed(svc, &head.plan).map_err(|f| if state == "done" { done_plan_gone() } else if f.code == "not_found" || f.state == Some("expired") { Failure::refused("The run's plan is gone or older than 30 days, so the run cannot be resumed.", "plan_gone") } else { f })?;
    if let Some(r) = &rec {
        same_plan_bytes(r, sha.as_deref())?;
    }
    same_run(&head, &plan)?;
    same_mode(&plan, a)?;
    appliable(svc, &plan, &comp::own_long(svc))?;
    // The journal first: a source this run's move renamed or emptied away is not missed.
    let (evs, refused) = read_journal_keyed(&c, &id, rec.as_ref().map(|r| &r.key), &*svc.after_read)?;
    check_undo_before_resume(&head, &evs)?;
    let st = rebuild(laid.len(), &evs, plan.mode == "move");
    if state == "done" && !any_kept_may_pass(&plan.mode, &laid, &st) {
        return Err(Failure::refused("That run is done: nothing is left to do.", "done"));
    }
    let mut proven = prove(svc, &plan, &gone_sources(&plan, &st))?;
    let dest_locks = take_dest_locks(&c, &dest_keys(&plan))?;
    let _locks = Locks { _run: run_lock, _dest: dest_locks };
    // The plan's mark names this run (a kill between the head and the mark left none: made now).
    claim_plan(&plans_folder, &plan, &id)?;
    let mut prior = Prior::of(&evs, refused);
    head.attempts = next_attempt(&c, &head)?;
    head.state = "running".into();
    head.owner = Some(me());
    head.updated = (svc.now_ms)();
    head.verify = head.verify || a.verify;
    if let Some(r) = rec.as_mut() {
        record_state(svc, &id, r, "running")?;
    }
    write_head(&c, &head)?;
    let mut log = Log::keyed(&c, &id, head.attempts, rec.as_ref().map(|r| r.key))?;
    prior.record = rec;
    dev_pause("after_resume_head");
    let chain = dest_chain(plan.dest_make.len(), &evs);
    prior.dest_made = made_or_pause(svc, &c, &mut head, &mut log, &mut proven, &chain)?;
    Ok(work(svc, &c, &mut head, &plan, laid, st, &proven, log, a, hooks, prior))
}

/// The rows worked through, then the head written with how it ended, and the result.
#[allow(clippy::too_many_arguments)]
fn work(svc: &Services, c: &OwnFolder, head: &mut Head, plan: &PlanFile, laid: Vec<Laid>, st: Vec<RowState>, proven: &Proven, log: Log, a: &Want, hooks: Hooks, prior: Prior) -> core::Outcome<J> {
    let total_rows = laid.len() as u64;
    let bytes_done = st.iter().zip(&laid).enumerate().filter(|(_, (s, l))| s.result.as_deref() == Some("done") && !l.dir && matches!(l.ask, Ask::Copy | Ask::Replace | Ask::KeepBoth)).map(|(i, _)| plan.rows[i].size).sum::<u64>();
    let bytes_total = still_to_write(plan, &laid, &st) + bytes_done;
    let rows_done = st.iter().filter(|s| finished(s)).count() as u64;
    let dest_made = prior.dest_made;
    let mut record = prior.record;
    let mut w = Work {
        svc,
        no_rename: HashSet::new(),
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
    } else if c2.not_done > 0 || any_kept_may_pass(&plan.mode, &w.laid, &w.st) {
        // A move with an original kept for a reason that may pass is not done: `--retry-failed`
        // tries it again. One kept only because something of it did not travel ends done (a retry
        // cannot help it; the result still says originals_kept).
        "partial".into()
    } else {
        "done".into()
    };
    // Elevated: the state the run ends in goes into its admin-only record first.
    let recorded = match record.as_mut() {
        Some(r) => record_state(svc, &head.id, r, &head.state),
        None => Ok(()),
    };
    let saved = recorded.and(write_head(c, head));
    let (result, mut error) = result_doc(head, plan, &w.laid, &w.st, a.limit, w.halted, (w.cleaned, w.cleaned_left, w.unlisted), dest_made);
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
fn clean_only(svc: &Services, c: &OwnFolder, head: &Head, plan: &PlanFile, laid: Vec<Laid>, st: Vec<RowState>, proven: &Proven, attempt: u32, prior: Prior, key: Option<MacKey>) -> Result<Cleaned, Failure> {
    let log = Log::keyed(c, &head.id, attempt, key)?;
    let halt = || None;
    let mut sink = |_: &Progress| {};
    let mut w = Work {
        svc,
        no_rename: HashSet::new(),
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

/// A run opened for discard or undo.
struct Opened {
    c: OwnFolder,
    _lock: guard::Lock,
    head: Head,
    plan: PlanFile,
    laid: Vec<Laid>,
    st: Vec<RowState>,
    /// None when the run never finished making the destination, or Undo already removed it.
    proven: Option<Proven>,
    prior: Prior,
    chain: Vec<DestLevel>,
    /// The run's journal key (an elevated command on a run an elevated apply recorded).
    key: Option<MacKey>,
    /// That run's admin-only record: its state is the one an elevated discard or undo goes by.
    rec: Option<RunRecord>,
}

/// The run read for discard or undo: its lock taken, head, plan (to know the rows), journal, and
/// the destination proved again (the sources are not needed): by the plan's identity, or for a
/// destination this run made, by the identity its journal recorded making it with.
fn open_run(svc: &Services, id: &str, for_undo: bool) -> Result<Opened, Failure> {
    let c = copies(svc, false).map_err(|f| if f.code == "not_found" { Failure::new("not_found", "There is no such copy run (history lists them).").with_value(OsStr::new(id)) } else { f })?;
    let lock = take_run_lock(&c, id)?;
    let head = read_head(&c, id)?;
    // The elevated-shell rule: an elevated discard or undo only of a run an elevated apply
    // recorded, its plan the very file the record names, its journal every line tagged.
    let rec = if cs::bound_shell(svc.elevated) { Some(run_record_of(svc, id)?) } else { None };
    let (plan, laid, _p, sha) = load_plan_hashed(svc, &head.plan).map_err(|f| if f.code == "not_found" || f.state == Some("expired") { Failure::refused("The run's plan is gone or older than 30 days, so what the run made can no longer be told row by row.", "plan_gone") } else { f })?;
    if let Some(r) = &rec {
        same_plan_bytes(r, sha.as_deref())?;
    }
    same_run(&head, &plan)?;
    let (evs, refused) = read_journal_keyed(&c, id, rec.as_ref().map(|r| &r.key), &*svc.after_read)?;
    let key = rec.as_ref().map(|r| r.key);
    let st = rebuild(laid.len(), &evs, plan.mode == "move");
    let prior = Prior::of(&evs, refused);
    let chain = dest_chain(plan.dest_make.len(), &evs);
    let want = if plan.dest_make.is_empty() {
        plan_id(&plan.dest_id)?
    } else {
        // After Undo removed the destination, only its parents can remain to undo.
        // Never open a replacement at the old name to work on the rows again.
        match chain.last().filter(|l| !(for_undo && l.made && l.undone)).and_then(|l| l.id.clone()) {
            Some(rec) => rec.as_deref().and_then(parse_id),
            None => return Ok(Opened { c, _lock: lock, head, plan, laid, st, proven: None, prior, chain, key, rec }),
        }
    };
    // The destination alone, judged and reached again by identity.
    let places = plan_places(svc, &plan);
    let judge = Judge { places: &places, cwd: &svc.cwd, look: &svc.look, probe: &*svc.probe };
    let dest = match judge.judge(&comp::plain_form(&plan.dest)) {
        Ok((c, What::Folder)) => c,
        Ok(_) | Err(Refused::Missing) => return Err(Failure::new("changed", "The destination folder is no longer there, so nothing was done.").with_state("gone").with_path(&plan.dest)),
        Err(r) => return Err(comp::refused("destination", &plan.dest, r)),
    };
    let r = reach(svc, &dest).map_err(|r| walk_refusal("destination", &plan.dest, r))?;
    if !r.is_folder() || identity(r.folder_raw()) != want {
        return Err(Failure::new("changed", "The destination folder is not the folder the run copied into, so nothing was done.").with_state("dest_changed").with_path(&plan.dest));
    }
    drop(r);
    let proven = Proven { dest: Root { checked: dest, id: want, what: What::Folder, gone: false }, sources: Vec::new(), make: None };
    Ok(Opened { c, _lock: lock, head, plan, laid, st, proven: Some(proven), prior, chain, key, rec })
}

/// `discard <run id>`: a paused, interrupted or partial run ended for good: its temporary files
/// removed, what was copied whole kept (destination folders it made too).
pub fn discard(svc: &Services, id: &str) -> core::Outcome<J> {
    let r = (|| -> Result<J, Failure> {
        let o = open_run(svc, id, false)?;
        let (c, mut head, plan) = (o.c, o.head, o.plan);
        // Elevated: the state its record keeps.
        let state = trusted_state(&head, o.rec.as_ref()).to_string();
        match state.as_str() {
            "running" | "paused" | "partial" => {}
            "done" => return Err(Failure::refused("That run is done: there is nothing to discard (undo takes a copy run back).", "done")),
            _ => return Err(Failure::refused("That run was discarded or undone already.", if state == "discarded" { "discarded" } else { "undone" })),
        }
        let attempt = next_attempt(&c, &head)?;
        // A destination never made whole: no row wrote there, so no temporary file can be there.
        let (laid, st, cleaned) = match &o.proven {
            Some(p) => clean_only(svc, &c, &head, &plan, o.laid, o.st, p, attempt, o.prior, o.key)?,
            None => (o.laid, o.st, (0, o.prior.refused, 0)),
        };
        head.attempts = attempt;
        head.state = "discarded".into();
        head.owner = None;
        head.counts = counts(&plan, &laid, &st);
        head.updated = (svc.now_ms)();
        write_head(&c, &head)?;
        forget_run(svc, &head.id);
        let summary = format!("Run {} is discarded: {} temporary files removed{}; what it copied stays.", head.id, cleaned.0, if cleaned.1 > 0 { format!(", {} left (not provably its own)", cleaned.1) } else { String::new() });
        Ok(J::result(summary, vec![("run", J::from(head.id.as_str())), ("state", J::from("discarded")), ("temps_removed", J::from(cleaned.0)), ("temps_left", J::from(cleaned.1)), ("temps_unlisted", J::from(cleaned.2)), ("counts", counts_j(&head.counts))]))
    })();
    match r {
        Ok(j) => core::Outcome::ok(j),
        Err(f) => core::Outcome::fail(f),
    }
}

/// The destination folders a run made, removed deepest first: each only when the journal says this
/// run made it, it is empty and it still has the identity it was made with, reached from the folder
/// the plan made them in (proved by identity) by handle, name by name. Its outcome in the journal.
/// Returns how many went, and the paths (below that folder) of those left.
fn undo_dest_chain(svc: &Services, log: &mut Log, plan: &PlanFile, chain: &[DestLevel]) -> (u64, Vec<String>) {
    let names: Vec<OsString> = plan.dest_make.iter().map(|n| n.as_os_str().to_os_string()).collect();
    let mut removed = 0u64;
    let mut left = Vec::new();
    let base = plan.dest_base.as_deref().map(comp::plain_form).and_then(|b| guard::check_path(&b, &svc.cwd, &plan_places(svc, plan)).ok());
    let want_base = plan.dest_base_id.as_deref().and_then(parse_id);
    for k in (0..names.len()).rev() {
        let Some(lv) = chain.get(k) else { continue };
        if !lv.made || lv.undone {
            continue;
        }
        let shown = names[..=k].iter().map(|n| n.to_string_lossy().into_owned()).collect::<Vec<_>>().join("\\");
        let id = lv.id.clone().flatten().as_deref().and_then(parse_id);
        let gone = (|| {
            let r = reach(svc, base.as_ref()?).ok()?;
            if !r.is_folder() || identity(r.folder_raw()) != want_base {
                return None;
            }
            let mut cur: Option<OwnedHandle> = None;
            for n in &names[..k] {
                cur = Some(open_child_dir(cur.as_ref().map_or(r.folder_raw(), raw), n).ok()?);
            }
            Some(drop_empty_folder(cur.as_ref().map_or(r.folder_raw(), raw), &names[k], id))
        })()
        .unwrap_or(false);
        let _ = log.put(&Ev::DestUndone { level: k as u32, removed: gone });
        if gone {
            removed += 1;
        } else {
            left.push(shown);
        }
    }
    (removed, left)
}

/// `undo <run id>`: every file this run made (its journal's placed lines, not a replace) removed
/// when it is still exactly as made (identity, size, time), then every folder it made when empty
/// and still that folder (the destination folders it made last); nothing else.
pub fn undo(svc: &Services, id: &str, limit: usize) -> core::Outcome<J> {
    let r = (|| -> Result<(J, Option<Failure>), Failure> {
        let o = open_run(svc, id, true)?;
        let (c, mut head, plan, chain) = (o.c, o.head, o.plan, o.chain);
        let mut rec = o.rec;
        // Every rule from the PLAN (re-loaded, digest-checked, the head compared with it); elevated,
        // the state from the run's record.
        let state = trusted_state(&head, rec.as_ref()).to_string();
        if let Some(why) = undo_why(&plan.mode, &plan.if_exists, &state, plan_replaces(&plan)) {
            let msg = match why {
                "move_run" => "That run moved files: the way back is a move (plan it), so nothing was undone.",
                "overwrite_rule" => "That run's plan could replace files (its rule, or a file's own overwrite answer), and a replaced file is gone, so the command line does not undo it.",
                _ => "That run was undone already.",
            };
            return Err(Failure::refused(msg, why));
        }
        let dest_locks = take_dest_locks(&c, &dest_keys(&plan))?;
        let attempt = next_attempt(&c, &head)?;
        // No row work if the destination was never made whole or Undo already removed it.
        let (laid, mut st, cleaned) = match &o.proven {
            Some(p) => clean_only(svc, &c, &head, &plan, o.laid, o.st, p, attempt + 1, o.prior, o.key)?,
            None => (o.laid, o.st, (0, o.prior.refused, 0)),
        };
        let proven = o.proven;
        let mut log = Log::keyed(&c, &head.id, attempt, o.key)?;
        // Persist the direction before removing anything. Undo can continue after a crash,
        // but Resume must not count files that this attempt already removed.
        head.state = "partly_undone".into();
        head.owner = None;
        head.updated = (svc.now_ms)();
        if let Some(r) = rec.as_mut() {
            record_state(svc, &head.id, r, "partly_undone")?;
        }
        write_head(&c, &head)?;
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
        let rows_there = if proven.is_some() { laid.len() } else { 0 };
        for i in (0..rows_there).rev() {
            let Some(p) = &proven else { break };
            let Some(placed) = st[i].placed.clone() else { continue };
            let (pid, now_id, size, mtime, replaced) = (placed.id.clone(), placed.now_id().to_string(), placed.size, placed.mtime, placed.replaced);
            if replaced || st[i].undone.as_deref() == Some("removed") || laid[i].dir {
                continue;
            }
            // Only a row the PLAN says had nothing there (a copy, a file kept beside), and only the
            // very file this run made for that row: the placed identity one of the row's own
            // "made" identities. Anything else is never touched.
            if !matches!(laid[i].ask, Ask::Copy | Ask::KeepBoth) || !matches!(plan.rows[i].action.as_str(), "copy" | "keep_both") || !st[i].made_ids.contains(&pid) {
                continue;
            }
            let rel = laid[i].tdir.clone();
            if fold.as_ref().is_none_or(|(at, _)| *at != rel) {
                fold = None;
                match p.dest.open(svc, &rel) {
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
                // The made file by its identity at its final name (`at`, read after its rename
                // into place: on FAT and exFAT that is the entry's place, and a file made again or
                // renamed over it got another one, measured; a line from before has none and is judged
                // by the temporary file's id, so on a stick it is left), size and time. Never by
                // name, size and time alone: a look-alike made since is not this run's.
                Ok(h) => match info(raw(&h)) {
                    Ok(x) if !x.is_link() && x.attrs & A_REPARSE == 0 && comp::id_text(x.id.unwrap_or_default()) == now_id && x.size == size && x.mtime == mtime && x.links == 1 => {
                        if guard::delete_by_handle(&h, true).is_ok() {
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
        for i in (0..rows_there).rev() {
            let Some(p) = &proven else { break };
            let Some(did) = st[i].dir.clone() else { continue };
            // Only a folder the plan makes (never one it merges into).
            if st[i].undone.as_deref() == Some("removed") || laid[i].ask != Ask::Make || !laid[i].dir {
                continue;
            }
            let gone = match p.dest.open(svc, &laid[i].tdir) {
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
        drop(proven);
        // Last, the destination folders this run made (deepest first, each only empty and itself).
        let (chain_removed, chain_left) = undo_dest_chain(svc, &mut log, &plan, &chain);
        folders_removed += chain_removed;
        for path in chain_left {
            left_total += 1;
            if left.len() < limit {
                left.push(J::obj(vec![("path", J::Str(path)), ("why", J::from("not_empty_or_changed"))]));
            }
        }
        drop(dest_locks);
        head.attempts = attempt + 1;
        head.state = if left_total == 0 { "undone".into() } else { "partly_undone".into() };
        head.owner = None;
        head.updated = (svc.now_ms)();
        write_head(&c, &head)?;
        if head.state == "undone" {
            forget_run(svc, &head.id);
        }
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
    let why = undo_why(&h.mode, &h.if_exists, &h.state, h.replaces);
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
                    let st = rebuild(laid.len(), &evs, plan.mode == "move");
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
/// they were last written; a live run's never (its lock). A partial run too: its plan is long past
/// its 30 days by then, so nothing can carry it on.
pub(crate) fn prune(svc: &Services) {
    if let Ok(c) = copies(svc, false) {
        // Each run judged once: its record may go before its journals, which then still go with it.
        let judged = std::cell::RefCell::new(std::collections::HashMap::new());
        let ended = |n: &OsStr| {
            let Some(n) = n.to_str() else { return false };
            let Some(id) = n.get(..20).filter(|i| is_run_id(i)) else { return false };
            let rest = &n[20..];
            (rest == ".json" || rest.strip_prefix(".log").is_some_and(|k| k.parse::<u32>().is_ok()))
                && *judged.borrow_mut().entry(id.to_string()).or_insert_with(|| !live(&c, id) && read_head(&c, id).is_ok_and(|h| matches!(h.state.as_str(), "done" | "partial" | "discarded" | "undone" | "partly_undone")))
        };
        let _ = c.prune(&ended, Duration::from_secs(KEEP_DAYS * 86_400));
    }
}

/// The temporary file's bytes written out of Windows' cache to the drive, through its own handle.
/// A file system that cannot flush at all (ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED) is let
/// be, as in the window's copy.
fn flush_temp(temp: &OwnedHandle) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::FlushFileBuffers;
    // SAFETY: the temporary file's open handle (written through it), alive for the call.
    if unsafe { FlushFileBuffers(raw(temp)) } == 0 {
        let e = std::io::Error::last_os_error();
        if !matches!(e.raw_os_error(), Some(1 | 50)) {
            return Err(e);
        }
    }
    Ok(())
}
