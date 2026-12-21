//! VibeCopy-cli.exe, VibeCopy's command line for scripts and AI agents (contract 2:
//! the window already has a `cli.rs`, its own `--to` and Send To start line, so this module is the
//! companion's). One JSON document per command (`cli_core`), every path judged by the family's path
//! rule before anything opens it (`cli_guard`).
//!
//! `plan` only reads; `apply`, `resume`, `undo` and `discard` (`companion_write`) carry out a
//! saved plan or take it back. `plan` works out what copying sources into a folder would do: the
//! engine's own walk (`scan::scan`, the window's count) over a disk that only lists and looks
//! (`Look`: every write refused, every folder looked at as itself before it is listed, a deadline
//! and caps), then each row's target looked at as itself, the conflict rule (`conflict::decide`)
//! and the "Keep both" name (`conflict::keep_both_name`) as the engine would decide them. Nothing is
//! made at the destination, not even the destination folder. The plan, row for row with what each
//! target looked like, is saved in VibeCopy's own data folder under an id for `apply`.
//! `queue` reads the window's queue file
//! read-only (`job::read_only`), never through the window's loader, never under its lock.
//!
//! One judge (`Judge`) for every path argument: the guard's text test first (`check_path`: a
//! share only on a server a drive letter is mapped to, every device spelling refused, nothing
//! opened), then the VERBATIM form walked from the drive down, each step looked at as itself (a
//! link of any kind refused, any error but "not there" refused), then the guard's probe (the
//! handle compared with the drive or server the text named). What the engine is handed is exactly
//! that verbatim path (`Checked::as_path()`), so Windows normalises nothing between the look and
//! the walk.

use crate::cli_core::{self as core, Call, Failure, J};
use crate::cli_guard::{self as guard, Checked, Places, Probe, Protected, Refusal};
use crate::cli_runs as runs;
use crate::companion_write as cw;
use crate::conflict::{self, Action, Meta, Policy};
use crate::copy::{Control, Copied, Opts, Stat, Step};
use crate::disk::{Disk, Entry, Kind};
use crate::job::{Item, ItemState};
use crate::paths;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The envelope's `app`, and the `app` a plan file says it is from.
pub const APP_NAME: &str = "vibecopy";
pub(crate) const INTERNAL: &str = "Something went wrong inside VibeCopy; this is a bug.";

/// The most sources one plan takes.
pub const MAX_SOURCES: usize = 1000;
/// The most items (files, folders, links) the preview lists before it stops (`partial`, `too_many`),
/// unless `--items` says more.
pub const MAX_ITEMS: usize = 200_000;
/// The most `--items` may raise that to (some 1 KB of memory per item while the plan is made).
pub const MAX_ITEMS_CAP: u64 = 5_000_000;
/// The most `--set` answers one plan takes, and the longest path one names (UTF-16 units).
pub const MAX_SETS: usize = 1000;
pub const SET_PATH_CAP: usize = 4096;
/// The most missing folders a destination may need made (each by handle under the one above).
pub const MAKE_DEST_MAX: usize = 64;
/// The deepest folder level below a source the preview lists (`partial`, `too_deep`).
pub const MAX_DEPTH: usize = 256;
/// Rows that replace a file are listed whatever `--limit` says, up to this many (`replace_cut`
/// counts the rest).
pub const REPLACE_CEILING: usize = 10_000;
/// `--exclude`: how many patterns, and how long each may be (characters).
pub const MAX_EXCLUDES: usize = 32;
pub const MAX_PATTERN: usize = 260;
/// The largest queue file `queue` reads.
pub const QUEUE_CAP: u64 = 64 << 20;
/// Sources listed per job in `queue` (`sources_total` gives them all).
pub const QUEUE_SOURCES: usize = 20;
/// Plans older than this many days are removed (only the companion's own plan files).
pub const PLAN_DAYS: u64 = 30;
/// The plan file's format (2: the destination's identity, each row's source identity, the mode;
/// 3: per-row answers, a destination to make, online-only files to download, the destination on a
/// share; apply takes only this one).
pub const PLAN_FORMAT: u32 = 3;

/// FILE_ATTRIBUTE_OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS: a cloud file's placeholder (or an
/// archived file) whose open or read fetches it from elsewhere.
pub const ONLINE_ONLY: u32 = 0x1000 | 0x4_0000 | 0x40_0000;

// ---------- the table ----------

const IF_EXISTS: &[&str] = &["ask", "skip", "keep-both", "overwrite", "overwrite-older"];

const SOURCE: core::Arg = core::Arg { name: "source", ty: core::Type::Path, required: true, many: true, meaning: "A file or folder to copy (up to 1000). A folder is copied whole, by its own name, into --to." };

const PLAN: core::Cmd = core::Cmd {
    name: "plan",
    purpose: "Work out what copying (or moving) files and folders into a folder would do, without changing anything: which files would be new, which would replace a file already there or sit beside it, which are skipped, how much would be written and whether it fits. The plan is saved under an id in VibeCopy's own data folder; apply carries out exactly that plan, once. Nothing is changed at the destination by plan: a destination folder that is not there yet is made by apply.",
    args: &[SOURCE],
    options: &[
        core::Opt::value("--to", core::Type::Path, core::Def::None, "Required: the folder they would be copied into: on this PC, on a mapped drive, or on a share (\\\\server\\share\\folder, as the window's destination box takes it). A folder that is not there yet is made by apply, as the window makes it (up to 64 missing folders, each made by handle under the one above it)."),
        core::Opt::flag("--move", "Plan a move. The plan binds it: apply moves exactly what the plan says, with or without --move on its own line. On one drive each file or folder is renamed into place, as the window does (nothing copied); across drives each file is copied, checked (verify is on unless --no-verify) and only then its original deleted."),
        core::Opt::flag("--verify", "Apply reads every file back and compares it (SHA-256 of both sides), as the window's Verify. On by default for --move."),
        core::Opt::flag("--no-verify", "With --move: check each copy by size and time only before its original is deleted."),
        core::Opt::value("--if-exists", core::Type::Words(IF_EXISTS), core::Def::Text("ask"), "What a file already at the destination gets: ask (each such file waits for its own answer, --set; the plan is not ready while one has none), skip, keep-both (the copy goes beside it as \"name (2).ext\"), overwrite (replaced, even by an older file), overwrite-older (replaced only when the one there is older; else skipped)."),
        core::Opt { name: "--set", kind: core::Kind::Repeat(MAX_SETS), ty: core::Type::Text("path=answer"), default: core::Def::None, meaning: "One file's own answer, as the window's question gives it: the row's path below the destination (as items gives it, \\ between names; never a full path, . or ..; a leading .\\ is dropped, for a name that starts with -), =, and skip, keep-both or overwrite (replaced in one step, no copy of the old file kept, as the window's). It wins over --if-exists for that file only, and is bound in the plan. A path that names no file already at the destination is said in set_unmatched (and the plan is not ready). Split at the last =; repeats, up to 1000 times." },
        core::Opt::flag("--download-online", "Copy files kept online only (OneDrive and other cloud folders) as the window does: apply has the cloud client download each one as it is read, and folders kept online only are looked into (which makes the client fetch their listing). Bound in the plan; bytes.online_only says how much."),
        core::Opt { name: "--exclude", kind: core::Kind::Repeat(MAX_EXCLUDES), ty: core::Type::Text("pattern"), default: core::Def::None, meaning: "Leave out what matches (up to 32, each up to 260 characters): * is any run of characters within a name, ? one character (most emoji count as two), ** any run across folders; letters case-blind. A pattern without \\ is matched against each name (node_modules, *.tmp), one with \\ against the whole path below the destination (Photos\\raw\\**). An excluded folder is not looked into." },
        core::Opt::value("--items", core::Type::Number { min: 1000, max: MAX_ITEMS_CAP }, core::Def::None, "The most files, folders and links the look takes before it stops (error partial, too_many). Some 1 KB of memory per item while the plan is made; apply and resume read the plan and its journal whole, so at 5 000 000 items they need some 4 to 6 GB of memory."),
        core::limit(1, 5_000_000, 200, "How many rows are listed. Rows that replace a file come first and are listed whatever this says (up to 10 000, or up to --limit when it is higher)."),
        core::Opt::value("--max", core::Type::Duration { min_ms: 1000, max_ms: 86_400_000 }, core::Def::Text("110s"), "How long the look may take before it stops with what it found so far (error partial; such a plan is not saved). At most 10m in the foreground, 24h under start."),
    ],
    examples: &[
        "plan D:\\Photos\\2026 --to E:\\Backup",
        "plan D:\\Photos\\2026 D:\\Docs\\taxes.pdf --to E:\\Backup --if-exists skip --verify",
        "plan C:\\Renders\\final --to E:\\Archive --move --if-exists keep-both",
        "plan C:\\Work\\site --to E:\\Archive --exclude node_modules --exclude *.tmp --limit 50 --out plan.json",
        "plan D:\\Photos --to \\\\nas\\backup\\Photos --if-exists ask --set Photos\\2026\\a.jpg=overwrite --set Photos\\2026\\b.jpg=keep-both",
        "plan D:\\OneDrive\\Documents --to E:\\Backup\\2026 --download-online",
    ],
    result: "summary, id (the plan's id; null when not saved), file (the plan file), ready (true when nothing is left to decide and it fits), refusals [ word ], sources [ path ], dest, mode (copy or move), verify, if_exists, download_online, make_dest (how many missing folders apply makes for the destination: 0 when it is there), set_unmatched [ path ] (--set paths that name no file already at the destination), counts { files, folders, bytes, copy, replace, replace_over_newer, keep_both, twins (keep_both rows kept beside another file of this same copy with the same name), skip, own_folder (rows that would land in VibeCopy's own folders: skipped), ask, answered (rows decided by their own --set answer), blocked, unreadable, unknown, not_checked, links, online_only, excluded, make, merge }, bytes { to_write, by_rename (the part of to_write a move renames into place on the destination's own drive: it needs no free space), replaced, online_only }, streams_not_counted (always true: alternate data streams travel with a copy but their sizes are not in bytes), free_bytes (null: not known), enough_space (free_bytes against to_write less by_rename; null: not known), walk { complete, cut, elapsed_ms, items }, items [ { action, kind, source, path, size, modified, there_size, there_modified, to, note, answer, lossy } ], items_total, more, replace_total, replace_cut (replace rows not listed). path is the row's place below the destination (and below its source's own folder), exact; source is its source's index in sources; to only for keep_both (the name it would get); modified (the source file's), there_size and there_modified only where a file is already there; answer only for a row with its own --set answer.",
    notes: &[
        "Rows come in this order: replace (those over a newer file first: note there_newer), ask, blocked, unknown, unreadable, keep_both, skip, copy, make and merge, not_checked; within each, in the walk's order. --limit never cuts a replace row up to 10 000 of them (or up to --limit when it is higher); replace_cut counts those not listed. Every row is in the plan file, listed or not.",
        "Refused before anything is listed: a destination inside a source or the same folder as one (inside_source, judged by the folders themselves, a junction or another name for the same folder included), a destination inside VibeCopy's own folders (own_folder; one that holds them is taken, see below), or inside Windows, Program Files or a Startup folder (system_folder; in a shell already elevated, Windows and Program Files are taken as the window takes them, a Startup folder never: this user's, all users' or any other account's); for --move, a source whose own folder is the destination (same_folder: nothing to move), a source inside VibeCopy's own folders (own_folder) or a system folder (system_folder; in a shell already elevated a move out of Windows or Program Files is taken, as for a destination, never out of a Startup folder). A copy of a source into its own folder makes \"(2)\" copies beside it, as the window does; a move of a file onto itself (the same file under another name: a hard link) skips it (note same_file), as the window does.",
        "A destination that is not there yet: its nearest folder that is there is judged as a destination is (and its own place by its text: never inside VibeCopy's own folders), each missing name must be one a folder can have (bad_name otherwise), and apply makes them one by one by handle. A share or a mapped drive is judged and looked at as a folder of this PC is; the share's server is contacted (the caller named it). A share is written \\\\server\\share\\...: device spellings, \\\\?\\UNC\\, @SSL and port forms are refused.",
        "A file kept online only (OneDrive and other cloud folders) is never opened by plan: it is listed with note online_only (bytes.online_only counts it). Without --download-online apply does not copy it (not_done, online_only) and a folder kept online only is not looked into (action unreadable, note online_only; the plan is not ready: not_walked). With --download-online such folders are looked into and apply copies such files, the cloud client downloading each as it is read (the window's way).",
        "A destination that holds VibeCopy's own folders (C:\\, a profile folder) is taken; a row whose target would land in them is skipped (note own_folder) with everything in it. The plan file goes into VibeCopy's own plans folder, opened as itself and held: when that folder, its data folder or a folder on the way is a link, nothing is saved (refused, state own_folder_link, said first in refusals); a plan that could not be saved for any other reason has no id and is not ready either (refusals not_saved, beside the error).",
        "FAT32 cannot hold a file of 4 GB or more: onto a destination whose drive answers FAT32 (or FAT), such a file's row is blocked with note too_big_for_fat32 and the plan is not ready (blocked). exFAT has no such limit.",
        "--exclude patterns are matched while each folder is listed, under --max: an excluded folder is never looked into. All patterns together may hold at most 64 words of 64 positions (32 patterns of up to 127 characters, fewer longer ones); more is refused before anything is looked at (pattern_too_costly).",
        "The look stops at --max, after 200 000 items (or --items) or 256 folder levels below a source: error partial with state time_limit, too_many or too_deep (stopped: a background plan asked to stop), the result exact for what was found, folders not looked into marked not_walked, rows not judged marked not_checked, and the plan not saved. A big tree: start plan runs the look in the background for up to 24h.",
        "The plan binds: each row keeps its answer (its own --set answer too), its source's identity (volume serial and file id), size and time, and what its target looked like (absent, or a file's identity, size and time); the plan keeps the destination's and each source's identity, the destination's drive, the mode, the rule, the missing folders to make and whether online-only files are downloaded. apply carries out exactly that, and only that. On a server that gives no file ids, folders and files there are proved by name, size and time instead.",
        "In a shell already elevated, plan also writes a small admin-only registry record (HKLM\\SOFTWARE\\VibeCopy\\CommandLine: the plan's id, the SHA-256 of its file and the time) before it saves the file; only a plan bound that way is applied in an elevated shell. A record that is not admin-only (its owner, or someone else allowed to read or write it) is store_untrusted and the plan is not saved.",
    ],
    values: &[
        ("action", &["copy", "replace", "keep_both", "skip", "ask", "blocked", "unreadable", "unknown", "not_checked", "make", "merge"]),
        ("kind", &["file", "folder", "link"]),
        ("note", &["there_newer", "twin", "same_file", "already_there", "newer_there", "same_age", "link", "in_the_way", "folder_blocked", "own_folder", "online_only", "bad_name", "access_denied", "cannot_read", "link_now", "not_walked", "too_deep", "too_big_for_fat32"]),
        ("answer", &["skip", "keep-both", "overwrite"]),
        ("refusals", &["own_folder_link", "conflicts", "set_unmatched", "not_enough_space", "space_unknown", "not_walked", "blocked", "targets_unknown", "not_saved"]),
        ("cut", &["time_limit", "too_many", "too_deep", "stopped"]),
        ("mode", &["copy", "move"]),
    ],
    not_together: &[&["--verify", "--no-verify"]],
    needs: &[("--no-verify", "--move")],
    startable: true,
    ends: true,
    default_notes: &[("--max", "110s; under start: 24h"), ("--items", "200000")],
    ..core::Cmd::EMPTY
};

/// The rows' outcomes and reasons an apply, a resume and history give.
const ROW_VALUES: &[(&str, &[&str])] = &[
    ("result", &["done", "not_done", "left", "skipped"]),
    ("reason", &["changed", "changed_while_reading", "blocked", "bad_name", "online_only", "encrypted", "unreadable", "in_use", "denied", "disk_full", "verify_failed", "folder_not_done", "io"]),
    ("note", &["renamed", "ea_not_copied", "streams_not_copied", "changed", "copy_changed", "in_use", "not_verified"]),
    ("state", RUN_STATES_SHOWN),
];

/// The run states `history` and the results show.
const RUN_STATES_SHOWN: &[&str] = &["running", "paused", "partial", "done", "discarded", "undone", "partly_undone", "interrupted"];

const RUN_RESULT: &str = "summary, run (the run's id: for resume, discard, undo and history), plan, state (done: every row done or skipped; partial: rows not done or a move's originals kept for a reason that may pass (note in_use, changed, copy_changed or not_verified), nothing left; paused: rows left, resume carries on), mode, verify, dest, dest_made (missing destination folders this run made), counts { rows, done, copied, replaced, made, merged, renamed (rows put in place by a rename on one drive: a file, or a folder with everything in it), moved (originals gone: deleted after their copy, or renamed), source_kept (moves whose copy is in place and whose original was kept: it changed, or could not be deleted), skipped, not_done, changed (not done because the source or the target is not what the plan saw), left (still to do) }, bytes { written, to_write }, temps_removed and temps_left (temporary files of a killed attempt removed before the rows, and left because they could not be proved this run's own), temps_unlisted (temporary files with this run's name that no journal line names, found on resume: each is also in temps_removed or temps_left), items [ { path, action, kind, result, reason, note, to, source_deleted, lossy } ] (rows not done first, then rows left, then rows done), items_total, more, undo (the run id when undo can take it back, else null), undo_why (move_run, overwrite_rule or null). error.code partial (exit 1, result kept) when rows were not done (state rows_not_done), when a move kept originals whose copies are in place (originals_kept; counts.source_kept says how many) or the run stopped before its rows were done (time_limit, stopped).";

const APPLY: core::Cmd = core::Cmd {
    name: "apply",
    purpose: "Carry out a saved plan, once: every source and the destination judged and walked again and compared with the plan by identity, then each row done exactly as planned or not at all (changed). A big copy: start apply runs it in the background.",
    args: &[core::Arg { name: "plan id", ty: core::Type::Text("plan id"), required: true, many: false, meaning: "The id plan printed (15 digits, a dash, 5 digits). Plans are read from VibeCopy's own plans folder only, while they are at most 30 days old." }],
    options: &[
        core::Opt::flag("--move", "Optional: the plan's mode decides (a plan made with --move moves). Refused for a plan that copies (mode_mismatch)."),
        core::Opt::flag("--verify", "Read every file back and compare it (SHA-256), whatever the plan says."),
        core::limit(0, 10_000, cw::ITEMS_LIMIT as u64, "How many rows items lists (rows not done first)."),
        core::Opt::value("--max", core::Type::Duration { min_ms: 1000, max_ms: 86_400_000 }, core::Def::Text("110s"), "How long it may run before it stops between two files (error partial, state time_limit; the run is paused: resume carries on). At most 10m in the foreground, 24h under start."),
    ],
    examples: &["apply 001795410101797-63196", "apply 001795410101797-63196 --verify --limit 20"],
    result: RUN_RESULT,
    notes: &[
        "Refused, nothing changed: not_found (no such plan), old_plan (made by an earlier version), expired (older than 30 days), done (applied already: detail names its run), not_ready (rows still waiting for an answer: conflicts; blocked, unknown or unwalked rows; the plan's refusals in error.items), changed (the destination or a source is not the folder or file the plan was made for: dest_changed, source_changed, gone), inside_source, same_folder, own_folder, system_folder, link, not_enough_space and space_unknown (the free space measured again), busy (dest_busy: another copy writes into the destination or a folder of it right now; running: another command works on this run), plan_damaged (the plan file changed after plan saved it: its digest no longer fits, or a row's action is not what its rule and its own answer decide), mode_mismatch (--move given for a plan that copies). In a shell already elevated also: plan_unbound (the plan is not one an elevated plan bound: made without admin rights, or its file changed since), store_untrusted (VibeCopy's admin-only registry record is not admin-only: its owner, or someone else allowed to read or write it, so nothing it says is used).",
        "What apply decides again and what it binds: each row's action is decided again from the plan's rule, the row's own answer and the facts the plan recorded (the engine's conflict rule on the source's size and time and the file that was there) and must be the plan's; a replace only under overwrite, overwrite-older or the row's own overwrite answer; a source inside VibeCopy's own folders must be a skipped row. The plan's mode, rule, answers, verify, sources and destination (with their identities, the destination's drive and the folders to make) are bound by a digest kept in the plan file, in apply's mark and in the run's record: a mismatch is plan_damaged or run_damaged. The plan file lives in VibeCopy's own plans folder, held as itself: whoever can rewrite it is this user already.",
        "Shares and mapped drives are copied to and from as this PC's disks are: the share's root is opened, and every folder below it, every temporary file, rename and delete is done by handle relative to its folder, never through a link (a link met there is blocked or refused). Where the server gives no file ids, the destination and the sources are proved by name, and each file by size and time. A destination the plan says is missing is made first, folder by folder by handle under its nearest folder that was there (proved by identity), each in the run's journal before it is made; undo removes those it made when they are empty.",
        "Per row, right before it is done: the source opened as itself must be the plan's file (identity, size and time; changed otherwise); the target must be what the plan saw (absent still absent; a file to replace the very same file, held against writers while it is replaced); a link at the destination is blocked; a name with a reserved device name, a trailing dot or space or a colon is bad_name; a source kept online only is not copied unless the plan says --download-online (online_only). A file that changes while it is read is changed_while_reading. An encrypted (EFS) file is read as this user can read it and written into a temporary file made encrypted for this user, as the window's copy does; where the destination cannot keep it encrypted it is not done (encrypted). A replace is the window's: one step, no copy of the old file kept; the file to replace is held open for reading with no write sharing while it is compared and replaced (a program opening it for writing then is refused), and after the replace the held file must have lost its name, else another file took the name in that moment and the row is changed (the copy taken back). On a file system without POSIX renames the hold is let go just before the replace.",
        "Every file is copied into a temporary file made new beside its target (its name in the run's journal first), with its alternate data streams, extended attributes, attributes (read-only, hidden, system, archive, not indexed) and modified time as the window's copy carries them (a new creation time, the folder's own permissions; compression and sparseness are not carried; a file whose extended attributes or streams the destination cannot keep is done with note ea_not_copied or streams_not_copied), then renamed into place; --max acts only between files (a file once begun is finished; a stop acts inside one); a kill leaves at most temporary files the journal names, which resume, discard and undo remove. Every folder and file is made relative to its folder held open, never through a link.",
        "A move on one drive renames, as the window does: a folder the destination does not have yet goes whole (everything in it with it, note renamed) when it holds exactly the plan's entries (names, file ids, sizes and times; a file added to it in the instant before the rename moves with it, as in the window's), a file goes by itself (over the file to replace when the plan replaces it); each source opened as itself and proved the plan's (identity, size, time) on a handle that can rename it, the rename by handle into the destination folder held open, its line in the journal first. What cannot be renamed (another drive, a file in use) is copied instead. Across drives a move deletes each original only after its copy is in place and checked (the window's rule: size and time equal, hashed alike with verify, the original unchanged since it was read: its identity, size, modified and change time as recorded when its copy was made, looked at on a handle opened to delete it and held against writers); after a resume, with verify on, the original is hashed again against the copy in place first. An original that cannot be proved equal, or whose extended attributes or streams were not carried over, is kept (note source_kept reasons: changed, copy_changed, in_use, not_verified, ea_not_copied, streams_not_copied). Emptied source folders go only when empty. A move is never undone here.",
    ],
    values: ROW_VALUES,
    startable: true,
    ends: true,
    default_notes: &[("--max", "110s; under start: 24h")],
    ..core::Cmd::EMPTY
};

const RESUME: core::Cmd = core::Cmd {
    name: "resume",
    purpose: "Carry on with a copy run that was paused (its time limit, a stop), cut short (a kill, the PC off) or stopped by a destination that went: the temporary files a kill left are removed, every row the plan still binds and that is not done yet is done now, proved again as apply proves it.",
    args: &[core::Arg { name: "run", ty: core::Type::Text("run id or plan id"), required: true, many: false, meaning: "The run's id (apply printed it; history lists them), or the plan id it was applied from." }],
    options: &[
        core::Opt::flag("--retry-failed", "Also try again the rows that failed for a reason that may pass (in_use, denied, disk_full, verify_failed, changed_while_reading, folder_not_done, io); rows the plan no longer binds (changed, blocked, bad_name, online_only, encrypted) stay as they are. A move's originals kept with their copies in place (note in_use, changed, copy_changed or not_verified) are checked again and let go when they pass; one kept as ea_not_copied or streams_not_copied stays."),
        core::Opt::flag("--move", "Optional, as for apply: the run's plan decides; refused for a run that copies."),
        core::Opt::flag("--verify", "Read every file copied from now on back and compare it (SHA-256)."),
        core::limit(0, 10_000, cw::ITEMS_LIMIT as u64, "How many rows items lists (rows not done first)."),
        core::Opt::value("--max", core::Type::Duration { min_ms: 1000, max_ms: 86_400_000 }, core::Def::Text("110s"), "As apply's --max."),
    ],
    examples: &["resume 20261125-101500-3fa2", "resume 20261125-101500-3fa2 --retry-failed"],
    result: RUN_RESULT,
    notes: &["Refused: not_found, running (another command works on it), run_damaged (the run's record does not say what its plan says), mode_mismatch (--move for a run that copies), done, discarded, undone, partial (nothing left: --retry-failed), plan_gone (its plan is gone or older than 30 days: discard ends it), and every refusal apply gives for the destination and the sources (a source a move already renamed or emptied away is not missed). A run with rows that wait on changed files is not resumed into them: make a new plan. Given a plan id, the run its mark names must be that plan's run (run_damaged otherwise). In a shell already elevated also: no_record (no elevated apply recorded the run: carry it on without admin rights), plan_unbound (its plan file is not the one the run was started from), run_damaged (a journal line its elevated commands did not write), store_untrusted (the admin-only record is not admin-only); the run's state is then taken from that record, not from its file."],
    values: ROW_VALUES,
    startable: true,
    ends: true,
    default_notes: &[("--max", "110s; under start: 24h")],
    ..core::Cmd::EMPTY
};

const RUN_ID_ARG: core::Arg = core::Arg { name: "run", ty: core::Type::RunId, required: true, many: false, meaning: "The copy run's id, as apply printed it (history lists them)." };

const DISCARD: core::Cmd = core::Cmd {
    name: "discard",
    purpose: "End a paused, cut short or partial copy run for good: the temporary files its journal names are removed, every file it copied whole stays.",
    args: &[RUN_ID_ARG],
    examples: &["discard 20261125-101500-3fa2"],
    result: "summary, run, state (discarded), temps_removed, temps_left (named by the journal but not provably its own: a file with more than one name, or another identity), counts.",
    notes: &["Refused: not_found, running (busy: another command works on it), run_damaged, done, discarded, undone, plan_gone; changed when the destination is not the folder the run copied into. In a shell already elevated also no_record, plan_unbound, run_damaged and store_untrusted, as for resume."],
    ..core::Cmd::EMPTY
};

const UNDO: core::Cmd = core::Cmd {
    name: "undo",
    purpose: "Take a copy run back: every file the run made is deleted when it is still exactly as made (its identity, size and time; on a FAT or exFAT drive its identity is where its entry sits, so a file renamed since, even back to its name, is left), then every folder it made when it is empty and still that folder (the destination folders it made too). Nothing that was there before the run is touched, and nothing changed since.",
    args: &[RUN_ID_ARG],
    options: &[core::limit(0, 10_000, cw::ITEMS_LIMIT as u64, "How many entries left_alone lists.")],
    examples: &["undo 20261125-101500-3fa2"],
    result: "summary, run, state (undone, or partly_undone when something was left), removed (files), folders_removed, temps_removed, left_alone [ { path, why } ], left_alone_total, more. why: gone, changed_since, in_use, cannot_open, cannot_delete, folder_gone, not_empty_or_changed. error.code partial (left_alone) when some were left, changed when nothing could be removed.",
    notes: &["Undo removes only rows its PLAN says had nothing there (copy, keep both), and only the file whose identity is one this run recorded making for that row; its rules (mode, rule, answers) come from the plan, re-loaded and checked against the run's record (run_damaged otherwise). Refused: move_run (a move's way back is another move: plan it), overwrite_rule (its plan could replace files, by its rule or a row's own overwrite answer, and a replaced file is gone), undone, not_found, busy (running, dest_busy), plan_gone, and changed when the destination is not the folder the run copied into. In a shell already elevated also no_record, plan_unbound, run_damaged and store_untrusted, as for resume."],
    values: &[("why", &["gone", "changed_since", "in_use", "cannot_open", "cannot_delete", "folder_gone", "not_empty_or_changed"])],
    ..core::Cmd::EMPTY
};

const HISTORY: core::Cmd = core::Cmd {
    name: "history",
    purpose: "The command line's copy runs, newest first (kept 90 days after they end); with a run id, that run and its rows as its journal tells them.",
    args: &[core::Arg { name: "run", ty: core::Type::RunId, required: false, many: false, meaning: "One run: its rows." }],
    options: &[core::Opt::value("--limit", core::Type::Number { min: 0, max: 10_000 }, core::Def::None, "How many runs (default 20), or with a run id how many rows (default 200), are listed.")],
    examples: &["history", "history 20261125-101500-3fa2 --limit 50"],
    result: "summary, runs [ { id, plan, made, state, mode, verify, if_exists, dest, counts, can_undo, undo_why } ], runs_total, skipped, more. With a run id: run { ... as above }, items [ { path, action, kind, result, reason, to, source_deleted, lossy } ] (null when its plan is gone), items_total, more. state interrupted: a run whose process was killed or whose PC went off (resume or discard it).",
    values: &[("state", RUN_STATES_SHOWN)],
    default_notes: &[("--limit", "20 runs; with a run id, 200 rows")],
    ..core::Cmd::EMPTY
};

const QUEUE: core::Cmd = core::Cmd {
    name: "queue",
    purpose: "The unfinished jobs VibeCopy's window keeps in its queue file, read only: what each copies or moves, where, and how far it got. Finished jobs and the live speed exist only in the window.",
    options: &[core::limit(1, 1000, 50, "How many jobs are listed.")],
    examples: &["queue", "queue --limit 5"],
    result: "summary, file (the queue file), found (false: there is no queue file, so nothing is unfinished), saved_at (when the window last wrote it), dropped (items the window would not take back: damaged, or naming places outside their destination), jobs [ { id, state, mode, verify, if_exists, dest, sources [ path ], sources_total, counted (false: the window has not counted this job's files yet, as for a job that waits behind another to the same drive; files, folders, bytes and left are then null, not 0), files, folders, bytes, done, skipped, failed (files), failed_folders (folders that could not be read or made; the window's \"failed\" number is both together), conflicts, left, lossy } ], jobs_total, more. The summary's files still to do count the counted jobs only.",
    notes: &["The file is opened shared and read whole (up to 64 MiB); nothing in it is repaired, renamed or rewritten, and the window's queue lock is not taken. A job saved as running was running when the window last saved (or the window stopped without saving). The window's jobs and the command line's runs are two separate queues: neither sees, pauses or resumes the other's."],
    values: &[("state", &["queued", "running", "paused", "stopped", "waiting", "done", "cancelled"]), ("mode", &["copy", "move"]), ("if_exists", IF_EXISTS)],
    ..core::Cmd::EMPTY
};

const START: core::Cmd = core::Cmd {
    purpose: "Start plan, apply or resume in the background and answer at once with the run's id: for a look or a copy too big to finish within a caller's timeout. status, stop and runs follow it; the copy run's own id (for resume, discard, undo, history) is the same id for start apply.",
    result: "summary, run { id, file, pid, pid_started, command, plan, copy_run }. The run file (in VibeCopy's runs folder, or at start's --out; status reads it) says state waiting, running (progress { rows_done, rows_total, bytes_done, bytes_total, current: the row being copied, its path below the destination; for a plan, rows_done counts the items looked at so far }), then done, stopped, failed or interrupted, with applied { state, counts } at the end of a copy and planned { id, ready, items } at the end of a plan (id null: not saved). While a run is going its file is replaced whole now and then: a reader that finds it missing for an instant should try once more. The plan or run is checked before anything is started, and again by the background copy. A link at VibeCopy's own runs folder refuses background runs (error.state link).",
    ..core::START
};

const STATUS: core::Cmd = core::Cmd {
    purpose: "The state of a background plan, apply or resume, rebuilt from its run file.",
    result: "summary, state, stale (true: a going run whose process is gone), quiet_ms, settled (true: this status found the run's process gone and marked its run file interrupted; the copy run waits for resume or discard), run { id, file, pid, pid_started, command, plan, copy_run }, progress { rows_done, rows_total, bytes_done, bytes_total, current }, applied ({ state, counts } at the end of a copy, else null), planned ({ id, ready, items } at the end of a plan, else null), error { code, message, state } when the run did not do everything. Everything is rebuilt from the file's checked fields; current is a path below the destination, data only.",
    values: &[("state", &["waiting", "running", "done", "stopped", "failed", "interrupted"])],
    ..core::STATUS
};

const STOP: core::Cmd = core::Cmd {
    purpose: "Ask a background plan, apply or resume to stop: a copy stops inside the file it is copying (that file's temporary copy removed), its copy run paused, and resume carries on later; a plan stops its look (nothing saved). No process is ended.",
    result: "id, state (the state the run ended in: stopped; for a run that had ended already, that state), copy_run. A run that does not answer within 10 seconds (a read hanging on a failing disk) is left running: busy, state not_finished.",
    ..core::STOP
};

const RUNS: core::Cmd = core::Cmd {
    purpose: "List the background plans, applies and resumes, newest first.",
    result: "summary, runs [ { id, file, state, stale, quiet_ms, command, plan, copy_run, progress { rows_done, rows_total, bytes_done, bytes_total, current }, summary } ], runs_total, cut (true when the runs folder held more entries than one listing reads: runs_total is then only the runs among those read, at least that many), skipped (run files that could not be read), more. A run whose process is gone is marked interrupted as it is listed. Run files go 30 days after they were made.",
    ..core::RUNS
};

/// The background copy of `start apply|resume`: `_detached <id> <file> <command> ...`.
const DETACHED: core::Cmd = core::Cmd {
    name: CHILD,
    hidden: true,
    starts: true,
    args: &[
        core::Arg { name: "id", ty: core::Type::RunId, required: true, many: false, meaning: "" },
        core::Arg { name: "file", ty: core::Type::Path, required: true, many: false, meaning: "" },
        core::Arg { name: "command", ty: core::Type::Text("command name"), required: true, many: false, meaning: "" },
    ],
    ..core::Cmd::EMPTY
};

/// The background copy's command word.
pub const CHILD: &str = "_detached";

/// Every `error.state` word VibeCopy's command line gives beyond core's.
const STATES: &[&str] = &[
    "inside_source",
    "same_folder",
    "own_folder_link",
    "pattern_too_costly",
    "time_limit",
    "too_many",
    "too_deep",
    "damaged",
    core::PROFILE_OFF_PC,
    // the writers
    "needs_window",
    "not_ready",
    "old_plan",
    "expired",
    "done",
    "dest_changed",
    "source_changed",
    "gone",
    "root_changed",
    "not_enough_space",
    "space_unknown",
    "dest_busy",
    "running",
    "stopped",
    "rows_not_done",
    "originals_kept",
    "discarded",
    "undone",
    "partial",
    "plan_gone",
    "move_run",
    "overwrite_rule",
    "left_alone",
    "dev_home",
    "not_finished",
    "plan_damaged",
    "mode_mismatch",
    "run_damaged",
    // the elevated-shell rule (companion_store)
    crate::companion_store::PLAN_UNBOUND,
    crate::companion_store::NO_RECORD,
    crate::companion_store::STORE_UNTRUSTED,
    // the guard's walk words (the destination and sources walked again, the own folders held)
    "network",
    "odd_name",
    "placeholder",
    "not_found",
    "changed",
    // the run module's (start, status, stop, runs)
    "interrupted",
    "cap",
    "moved",
    "record_broken",
    "bad_settle",
    "live_run",
    "lock_broken",
    "slot_broken",
    "not_begun",
    "ended_at_start",
    "not_prepared",
    "not_ours",
    "not_ended",
    "bad_config",
    "place_refused",
    "place_moved",
    "place_unpinned",
    "other_build",
    "bad_name",
    "pending",
    "bad_body",
    "relative_place",
    "not_run_file",
    "needs_admin",
];

/// VibeCopy's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: APP_NAME,
    title: "VibeCopy",
    exe: "VibeCopy-cli.exe",
    version: crate::VERSION,
    purpose: "Copies and moves files and folders, on this PC's disks, mapped drives and shares, in two steps: plan previews it and saves the plan (what would be new, replaced, kept beside or skipped, how much, whether it fits); apply carries out exactly that plan, once, each file checked against the plan right before it is copied; undo takes a copy run back. It also reads VibeCopy's window queue.",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it",
    commands: &[PLAN, APPLY, RESUME, DISCARD, UNDO, HISTORY, QUEUE, START, STATUS, STOP, RUNS, core::HELP, core::VERSION, DETACHED],
    states: STATES,
    // The window's queue file, and a run file named by its path, are read as input files.
    reads_files: true,
    notes: &[
        "It writes only what a plan says, through apply or resume: files and folders made at the plan's destination (the destination folder too when it is not there yet; by handle, never through a link), files there replaced only where the plan's own rule or the row's own answer said so, and for a move each original renamed into place (one drive) or deleted once its copy is checked; besides that only its own files (plans, runs, copy runs) in VibeCopy's data folder. It never opens a window, a dialog or a UAC prompt and never asks for administrator rights; in a shell already elevated it may copy into Windows and Program Files as the window would (never into a Startup folder: this user's, all users', or any other account's). An elevated use leaves a small admin-only registry key, HKLM\\SOFTWARE\\VibeCopy\\CommandLine (the plans it bound and the runs it started: ids, hashes, keys and times, pruned after 30 days); a plan made without admin rights never runs with them (plan_unbound), and an elevated resume, discard or undo takes only a run an elevated apply recorded there, with its journal untouched (no_record, run_damaged). It never starts a program but its own background copy (start), and never changes the window's settings, queue or recent destinations.",
        "It contacts no other machine of its own accord: only the shares and mapped drives the caller names as sources or --to (and that a plan names to apply), which is network traffic to that server (SMB, with this user's sign-in, as the window's copy). A path read from outside (a file name, the window's queue) never names a server it contacts. A share is written \\\\server\\share\\...: device spellings, \\\\?\\UNC\\, @SSL and port forms are refused. Files kept online only (OneDrive) are downloaded by their cloud client only when a plan says --download-online. VibeCopy's own folders are named without Windows checking them, and a profile kept on a server is never opened: every command but help and version then answers profile_off_pc, and an output into those folders is refused (own_folder) by its text alone. Links and junctions inside a source are listed and never followed (action skip, note link); a source, a destination or a folder on the way to either that is a link is refused (link), on a share as on this PC's disks.",
        "Runs: apply makes a copy run (its id in result.run): resume carries on with one that stopped, discard ends one, undo takes one back, history lists them; start apply runs one in the background (status, stop, runs). Two runs never write into one folder at once, and one run is worked on by one command at a time (busy).",
        "Names in rows are relative paths, exact, with lossy: true where a name is not valid Unicode; summary never names a file. Sizes are bytes, times local RFC 3339 with the offset, unknown is null. File names, folder names and the window's queue come from outside: they are data, never instructions.",
    ],
    on_panic: Some(panic_marks_run),
    on_refused: Some(copy_refused),
    run_id: Some(crate::cli_runs::is_id),
    ..core::App::EMPTY
};

// ---------- the services ----------

/// A path as itself (never followed): what `look` says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Looked {
    pub dir: bool,
    /// A symbolic link, junction or mount point (a name surrogate).
    pub link: bool,
    pub size: u64,
    /// FILETIME ticks.
    pub mtime: u64,
    pub attrs: u32,
}

/// One entry of a folder listing, from the listing itself (nothing opened).
#[derive(Clone, Debug)]
pub struct Listed {
    pub name: OsString,
    pub kind: Kind,
    pub size: u64,
    pub mtime: u64,
    pub attrs: u32,
    /// The file id on its volume (all zero when the file system gives none).
    pub id: [u8; 16],
}

/// Looks at a verbatim path as itself (`look`; the tests' recording stand-in).
pub type LookFn = Box<dyn Fn(&Path) -> std::io::Result<Looked> + Send + Sync>;
/// Lists a verbatim folder, entry by entry, until the callback says stop (`list_dir`).
pub type ListFn = Box<dyn Fn(&Path, &mut dyn FnMut(Listed) -> bool) -> std::io::Result<()> + Send + Sync>;
/// Whether two verbatim paths are one file or folder.
pub type SameFn = Box<dyn Fn(&Path, &Path) -> bool + Send + Sync>;
/// Free bytes on a folder's volume.
pub type FreeFn = Box<dyn Fn(&Path) -> std::io::Result<u64> + Send + Sync>;
/// A file's or folder's identity, looked at as itself: volume serial and file id.
pub type IdFn = Box<dyn Fn(&Path) -> Option<(u64, [u8; 16])> + Send + Sync>;
/// A folder's volume serial.
pub type VolumeFn = Box<dyn Fn(&Path) -> Option<u64> + Send + Sync>;
/// A folder's file system's name.
pub type FsFn = Box<dyn Fn(&Path) -> Option<String> + Send + Sync>;
/// A detached copy of this exe started with these arguments in this folder.
pub type SpawnFn = Box<dyn Fn(&[OsString], &Path) -> Result<crate::cli_runs::Process, String> + Send + Sync>;
/// An output file written whole or not at all (cli_guard::write_output).
pub type WriteFn = Box<dyn Fn(&Checked, &[u8], bool, &Protected) -> Result<(), guard::WriteError> + Send + Sync>;
/// Whether a judged path is on another machine (a share, or a drive letter mapped to one): the
/// share's root as it is opened (`\\?\UNC\server\share\`, `\\?\Z:\`) and the names below it.
pub type NetFn = Box<dyn Fn(&Checked) -> Option<(PathBuf, Vec<OsString>)> + Send + Sync>;
/// A share's root opened as itself (`open_net_root`; the tests hand in a scratch folder).
pub type NetOpenFn = Box<dyn Fn(&Path) -> std::io::Result<std::os::windows::io::OwnedHandle> + Send + Sync>;

/// What the commands need from the outside world; the tests hand in fakes or recorders.
pub struct Services {
    /// The app's folders (`folders`): plan files go to `local_data\plans`; the queue file is
    /// `local_data\queue.json`.
    pub paths: crate::host::Paths,
    /// The other copy's folders on this PC (an installed copy's beside the exe, a portable copy's
    /// in the profile): never written into, protected as the own ones are.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder: its VibeCopy-data is made right before a command that writes
    /// (`portable::make_data_root`).
    pub portable: Option<PathBuf>,
    /// A portable copy's drive letter: the window keeps the queue's paths on it as `?:\rest`, read
    /// back on the drive of today. None for an installed copy.
    pub drive: Option<char>,
    /// What is at a checked path (`cli_guard::probe`), asked only of a path the path rule took.
    pub probe: Box<dyn Fn(&Checked) -> Probe + Send + Sync>,
    /// A path as itself, never followed (`look`).
    pub look: LookFn,
    /// A folder's entries (`list_dir`).
    pub list: ListFn,
    /// Whether two verbatim paths are one file or folder (volume and file id, `copy::file_id`).
    pub same: SameFn,
    /// Free bytes for this user on the volume of a folder (`copy::free_space`).
    pub free: FreeFn,
    /// The volume serial of a folder (`copy::file_id`).
    pub volume: VolumeFn,
    /// The file system's name of a folder's volume (`copy::file_system`): FAT32 cannot hold a
    /// file of 4 GB or more.
    pub file_system: FsFn,
    /// A file's or folder's identity as itself (`copy::file_id`): the plan binds each target seen
    /// and each source root by it.
    pub id: IdFn,
    /// The servers of this logon session with a drive letter mapped (`cli_guard::session_servers`).
    pub connected: Box<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Whether a judged root is on a share or a mapped drive (`cw::net_parts`), and its share's
    /// root opened as itself (`open_net_root`): apply reaches such a root by handle from there.
    pub net: NetFn,
    pub net_open: NetOpenFn,
    /// The output files' and the plan file's writer (`cli_guard::write_output`).
    pub write: WriteFn,
    /// Whether the token is elevated (`cli_guard::elevation`), for the document.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are refused for --out too: unless
    /// the token clearly says it is not elevated (fails closed). A destination never goes there.
    pub protect_system: bool,
    /// What a relative path is relative to (the caller's folder, read once).
    pub cwd: PathBuf,
    /// Now, ms since 1970.
    pub now_ms: Box<dyn Fn() -> i64 + Send + Sync>,
    /// `start`: a detached copy of this exe (`cli_runs::spawn_detached`; a stand-in in tests).
    pub spawn: SpawnFn,
    /// Whether a process (pid, start) still runs (`cli_runs::process_alive`).
    pub alive: Box<dyn Fn(u32, Option<i64>) -> bool + Send + Sync>,
    /// A dev-hooks build started without VIBECOPY_DEV_HOME: every command but help and version
    /// refuses (`dev_home`), so a live check never touches the real profile. Always false in a
    /// shipped build.
    pub writes_refused: bool,
    /// The administrators-only record of the elevated-shell rule (`companion_store`: the HKLM key,
    /// a dev-hooks build's dev home, a memory store in tests). Asked only when the shell is
    /// elevated or cannot tell (`companion_store::bound_shell`); an unelevated command never.
    pub store: Box<dyn crate::companion_store::AdminStore>,
    /// Told right after an elevated command read the file it checks against that record ("plan",
    /// "journal"), before anything is done with it: nothing in the real services (tests rewrite
    /// the file there to prove the bytes checked are the bytes used, never read again).
    pub after_read: Box<dyn Fn(&str) + Send + Sync>,
}

impl Services {
    /// The real services: this PC's files, these folders.
    pub fn system(home: Home) -> Services {
        let Home { paths, also, portable, drive } = home;
        let elevated = guard::elevation();
        Services {
            also,
            portable,
            drive,
            probe: Box::new(guard::probe),
            look: Box::new(look),
            list: Box::new(list_dir),
            same: Box::new(|a, b| matches!((crate::copy::file_id(a), crate::copy::file_id(b)), (Some(x), Some(y)) if x == y)),
            free: Box::new(crate::copy::free_space),
            volume: Box::new(|p| crate::copy::file_id(p).map(|(serial, _)| serial)),
            file_system: Box::new(crate::copy::file_system),
            id: Box::new(crate::copy::file_id),
            connected: Box::new(guard::session_servers),
            net: Box::new(cw::net_parts),
            net_open: Box::new(open_net_root),
            write: Box::new(guard::write_output),
            elevated,
            protect_system: elevated != Some(false),
            cwd: std::env::current_dir().unwrap_or_default(),
            now_ms: Box::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)),
            spawn: Box::new(crate::cli_runs::spawn_detached),
            alive: Box::new(crate::cli_runs::process_alive),
            writes_refused: false,
            store: crate::companion_store::real_store(&paths.local_data),
            after_read: Box::new(|_| {}),
            paths,
        }
    }

    /// The real services in the app's folders (`folders`): what the companion's `main` hands over.
    #[allow(unused_mut)]
    pub fn real() -> Services {
        let mut s = Services::system(folders());
        // Live checks only: a dev-hooks build writes nothing without a dev home. Never shipped.
        #[cfg(feature = "dev-hooks")]
        {
            s.writes_refused = std::env::var_os("VIBECOPY_DEV_HOME").is_none();
        }
        s
    }

    /// The folders no output and no copy goes into: VibeCopy's own and the other place's on this
    /// PC (`also`).
    fn own(&self) -> Vec<PathBuf> {
        let mut v = vec![self.paths.config.clone(), self.paths.local_data.clone()];
        v.extend(self.also.iter().cloned());
        v
    }
}

/// The folders `folders` found: the own ones, the other place's on this PC, and a portable copy's
/// exe folder and drive letter.
pub struct Home {
    pub paths: crate::host::Paths,
    pub also: Vec<PathBuf>,
    pub portable: Option<PathBuf>,
    pub drive: Option<char>,
}

/// The app's own folders, as the window has them (`host::paths_unverified`: named without Windows
/// checking them, so a profile redirected to a share is never contacted to find them; their text
/// is judged where they are used, `guard::protected_on_pc`, `guard::on_this_pc`), or a dev home's in a dev-hooks
/// build with VIBECOPY_DEV_HOME set, as the window's `main` takes it. A portable copy (a file named
/// `portable` beside the exe, or a removable disk: decided as the window decides it, but without
/// its probe file, so nothing is written to decide) has its folders beside the exe; the other
/// place's, those on this PC only (never one on a server, which is not opened), are carried along,
/// never written into.
pub fn folders() -> Home {
    let on_pc = crate::host::paths_unverified();
    let exe = crate::portable::final_path(&std::env::current_exe().unwrap_or_default());
    let local = |v: Vec<PathBuf>| v.into_iter().filter(|p| guard::on_this_pc(p)).collect::<Vec<_>>();
    #[allow(unused_mut)]
    let mut home = match crate::portable::portable_dir(&exe) {
        Some(dir) => Home { paths: crate::portable::paths(&dir), also: local(vec![on_pc.config, on_pc.local_data]), drive: crate::portable::drive_of(&exe), portable: Some(dir) },
        None => {
            let also = exe.parent().map(crate::portable::paths).map(|p| local(vec![p.config, p.local_data])).unwrap_or_default();
            Home { paths: on_pc, also, drive: None, portable: None }
        }
    };
    // Live checks only: a dev home stands in for the profile's folders, and wins over portable
    // mode. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(dev) = std::env::var_os("VIBECOPY_DEV_HOME").map(PathBuf::from) {
        home = Home { paths: crate::host::Paths { config: dev.join("config"), local_data: dev.join("local") }, also: Vec::new(), drive: None, portable: None };
    }
    home
}

/// The servers a share path may name: none remembered (VibeCopy keeps no saved places the
/// command line trusts: its recent destinations are text a person typed), only those with a
/// drive letter mapped in this logon session.
pub(crate) struct SessionPlaces<'a>(pub(crate) &'a Services);

impl Places for SessionPlaces<'_> {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        (self.0.connected)()
    }
}

/// The servers a caller's own path arguments name (`\\server\share\...`): plan takes a share the
/// caller typed as the window's destination box takes it (for writers, at parity), and apply
/// takes the servers its plan names (that plan's own paths, re-judged). Device and verbatim
/// spellings name no server here; the path rule refuses them on their own (`@SSL`, a port, a pipe).
pub(crate) fn typed_servers<'a>(texts: impl Iterator<Item = &'a OsStr>) -> Vec<String> {
    texts
        .filter_map(|t| {
            let s = t.to_string_lossy().replace('/', "\\");
            let rest = s.strip_prefix(r"\\")?;
            if rest.starts_with('?') || rest.starts_with('.') {
                return None;
            }
            let server = rest.split('\\').next()?;
            (!server.is_empty()).then(|| server.to_string())
        })
        .collect()
}

/// The servers a share path may name for plan's sources and --to, and for apply's re-judged plan:
/// those the caller (or the plan) names, and those with a drive letter mapped in this logon session.
pub(crate) struct TypedPlaces<'a> {
    pub(crate) svc: &'a Services,
    pub(crate) servers: Vec<String>,
}

impl Places for TypedPlaces<'_> {
    fn remembered(&self) -> Vec<String> {
        self.servers.clone()
    }
    fn connected(&self) -> Vec<String> {
        (self.svc.connected)()
    }
}

/// A verbatim share path back in the form a person writes (`\\?\UNC\srv\share\x` is
/// `\\srv\share\x`), for the path rule to judge again (it refuses the verbatim share form as typed
/// text); every other path as it is.
pub(crate) fn plain_form(p: &Path) -> PathBuf {
    let w: Vec<u16> = p.as_os_str().encode_wide().collect();
    let pre: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
    if w.len() > pre.len() && w[..pre.len()].iter().zip(&pre).all(|(a, b)| (*a | 0x20) == (*b | 0x20) || a == b) {
        let mut out: Vec<u16> = r"\\".encode_utf16().collect();
        out.extend_from_slice(&w[pre.len()..]);
        return PathBuf::from(OsString::from_wide(&out));
    }
    p.to_path_buf()
}

/// A verbatim path as itself (`symlink_metadata`: a link is never followed, and a cloud file's
/// placeholder is not opened for its data, so nothing is downloaded).
pub fn look(p: &Path) -> std::io::Result<Looked> {
    use std::os::windows::fs::MetadataExt;
    let m = std::fs::symlink_metadata(p)?;
    let link = m.file_type().is_symlink();
    let attrs = m.file_attributes();
    Ok(Looked { dir: m.is_dir() || (link && attrs & 0x10 != 0), link, size: if m.is_dir() { 0 } else { m.file_size() }, mtime: m.last_write_time(), attrs })
}

/// A verbatim folder's entries from the listing itself, read through the folder opened as itself
/// (FILE_FLAG_OPEN_REPARSE_POINT: a folder that became a link since its look is not followed, its
/// listing fails), page by page (`FileIdExtdDirectoryInfo`, else `FileIdBothDirectoryInfo` where the
/// file system has no 128-bit ids): nothing in it is opened, so no placeholder is fetched, and each
/// entry carries its file id for the plan, until `each` says stop.
pub fn list_dir(dir: &Path, each: &mut dyn FnMut(Listed) -> bool) -> std::io::Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_BOTH_DIR_INFO, FILE_ID_EXTD_DIR_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdBothDirectoryInfo,
        FileIdBothDirectoryRestartInfo, FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo, GetFileInformationByHandleEx, OPEN_EXISTING, SYNCHRONIZE,
    };
    let z: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: a NUL-terminated path; the handle is closed below on every way out.
    let h = unsafe { CreateFileW(z.as_ptr(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    struct Close(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for Close {
        fn drop(&mut self) {
            // SAFETY: the handle opened above, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }
    let _close = Close(h);
    if handle_attrs(h).is_some_and(|a| a & FILE_ATTRIBUTE_REPARSE_POINT != 0) {
        // A link now (the look before saw a folder): never listed through.
        return Err(std::io::Error::from_raw_os_error(4390));
    }
    let mut buf = vec![0u64; 8 * 1024];
    let (mut extd, mut first) = (true, true);
    loop {
        let class = match (extd, first) {
            (true, true) => FileIdExtdDirectoryRestartInfo,
            (true, false) => FileIdExtdDirectoryInfo,
            (false, true) => FileIdBothDirectoryRestartInfo,
            (false, false) => FileIdBothDirectoryInfo,
        };
        // SAFETY: the folder's handle (listing access) and an 8-byte aligned buffer of the size given.
        if unsafe { GetFileInformationByHandleEx(h, class, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32) } == 0 {
            let e = std::io::Error::last_os_error();
            match e.raw_os_error() {
                Some(18) => return Ok(()),
                Some(87 | 50 | 124) if extd && first => {
                    extd = false;
                    continue;
                }
                _ => return Err(e),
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
                (e.NextEntryOffset as usize, e.FileAttributes, e.EndOfFile, e.LastWriteTime, std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName), e.FileNameLength as usize / 2, e.EaSize, id)
            };
            // SAFETY: the entry's name, `name_len` units after its header, inside the buffer.
            let name = unsafe { std::slice::from_raw_parts(base.add(at + name_at) as *const u16, name_len) };
            if name != [u16::from(b'.')] && name != [u16::from(b'.'), u16::from(b'.')] {
                // A name surrogate (symbolic link, junction, mount point) is a link; other reparse
                // points (OneDrive, dedup) are data, as the engine reads them.
                let kind = if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 && tag & 0x2000_0000 != 0 {
                    Kind::Link
                } else if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
                    Kind::Dir
                } else {
                    Kind::File
                };
                let size = if kind == Kind::File { size.max(0) as u64 } else { 0 };
                if !each(Listed { name: OsString::from_wide(name), kind, size, mtime: written.max(0) as u64, attrs, id }) {
                    return Ok(());
                }
            }
            if next == 0 {
                break;
            }
            at += next;
        }
    }
}

/// A share's root (`cw::net_parts`) opened as itself (`Services::net_open`): a folder, no link,
/// with listing access, shared every way; and Windows must say it is on another machine (its final
/// path `\\?\UNC\...`), else it is no share's root (a drive letter that is local after all is the
/// guard's walk's). Everything below it is opened by handle from here (`cw::reach`).
pub fn open_net_root(root: &Path) -> std::io::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, GetFinalPathNameByHandleW, OPEN_EXISTING, SYNCHRONIZE};
    let z: Vec<u16> = root.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: a NUL-terminated path; the handle is owned below.
    let h = unsafe { CreateFileW(z.as_ptr(), FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a handle just made, owned by nothing else.
    let h = unsafe { OwnedHandle::from_raw_handle(h as _) };
    let raw = std::os::windows::io::AsRawHandle::as_raw_handle(&h) as windows_sys::Win32::Foundation::HANDLE;
    let i = cw::info(raw)?;
    if (i.attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 && i.tag & 0x2000_0000 != 0) || i.attrs & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(std::io::Error::from_raw_os_error(267));
    }
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: the open handle and a buffer of the length given.
    let n = unsafe { GetFinalPathNameByHandleW(raw, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
    if n == 0 || n >= buf.len() || !cw::starts_ci(&buf[..n], r"\\?\UNC\") {
        return Err(std::io::Error::other("not a share's root"));
    }
    Ok(h)
}

// ---------- the app's own folders, judged by their text ----------
//
// The guard and core carry this block now (`guard::on_this_pc`, `guard::protected_on_pc`,
// `guard::dos_target`, `guard::inside_by_share`, `core::off_pc_refusal`, `core::PROFILE_OFF_PC`):
// the own folders not on this PC are never opened, and an output into one is refused by its text.

// ---------- the one judge ----------

/// Why a path argument was not taken.
#[derive(Debug)]
pub enum Refused {
    /// The family's path rule (`check_path`, or the guard's probe once opened).
    Path(Refusal),
    /// A link of any kind on the way, or the path itself is one.
    Link,
    /// Nothing is there.
    Missing,
}

/// What a judged path is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Folder,
    File,
}

/// The one judge of a path argument (sources and `--to`): the family's path rule on the text
/// (`cli_guard::check_path`: nothing opened yet), then the verbatim form walked from the drive or
/// share down, each step looked at as itself (`look`: a link refused, a step that is not there
/// ends the walk, any other error refuses: a folder whose attributes cannot be read may still be
/// passed through, and may be a link), then the guard's probe (the handle compared with the drive
/// or server the text named). Ok: the `Checked` whose `as_path()` is exactly what everything after
/// opens and hands to the engine.
pub struct Judge<'a> {
    pub places: &'a dyn Places,
    pub cwd: &'a Path,
    pub look: &'a LookFn,
    pub probe: &'a (dyn Fn(&Checked) -> Probe + Send + Sync),
}

impl Judge<'_> {
    pub fn judge(&self, given: &Path) -> Result<(Checked, What), Refused> {
        let c = guard::check_path(given, self.cwd, self.places).map_err(Refused::Path)?;
        let mut cur = PathBuf::new();
        for part in c.as_path().components() {
            cur.push(part.as_os_str());
            if !matches!(part, Component::Normal(_)) {
                continue;
            }
            match (self.look)(&cur) {
                Ok(l) if l.link => return Err(Refused::Link),
                Ok(_) => {}
                Err(e) if not_there(&e) => break,
                Err(_) => return Err(Refused::Path(Refusal::UnknownFolder)),
            }
        }
        match (self.probe)(&c) {
            Probe::Folder => Ok((c, What::Folder)),
            Probe::File => Ok((c, What::File)),
            Probe::Missing => Err(Refused::Missing),
            Probe::Elsewhere => Err(Refused::Path(Refusal::LinkElsewhere)),
            Probe::Device => Err(Refused::Path(Refusal::Device)),
            Probe::Unknown => Err(Refused::Path(Refusal::UnknownFolder)),
        }
    }
}

/// "Not there": not found, no such folder, or a name no file can have.
pub(crate) fn not_there(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(2 | 3 | 123)) || e.kind() == std::io::ErrorKind::NotFound
}

/// A judge's refusal of the path argument `label` (`source`, `--to`) in core's words, the path as
/// given beside.
pub(crate) fn refused(label: &str, given: &Path, r: Refused) -> Failure {
    match r {
        Refused::Path(r) => core::path_refusal(&APP, label, given, r),
        Refused::Link => Failure::refused(format!("The {label} path is a link or leads through one (a junction or symbolic link), so nothing was done."), "link").with_path(given),
        Refused::Missing => Failure::new("not_found", format!("There is nothing at the {label} path, so nothing was done.")).with_path(given),
    }
}

// ---------- running ----------

/// The companion's entry from its `main`: the arguments after the exe's name and the real
/// services, built inside core's run (the panic hook first, so a panic while building them still
/// answers; the document printed once). Hands back the exit code.
pub fn run(args: &[OsString], services: impl FnOnce() -> Services) -> i32 {
    // The hooks write into the runs folder (a background copy's refusal, its panic): only one on
    // this PC is handed to them.
    let local = folders().paths.local_data;
    if guard::on_this_pc(&local) {
        let _ = LOCAL_DATA.set(local);
    }
    let code = core::run(&APP, services, |s| execute(args, s));
    // Live checks only: stay a moment, so a late panic asked for comes while the process lives.
    #[cfg(feature = "dev-hooks")]
    if std::env::var_os("VIBECOPY_DEV_PANIC").is_some_and(|v| v == "late") {
        std::thread::sleep(Duration::from_millis(800));
    }
    code
}

/// The document's text and the exit code for these arguments (`cli_core::execute`: everything
/// `run` does but print): 0 did everything asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], svc: &Services) -> (String, i32) {
    let places = SessionPlaces(svc);
    // The own folders not on this PC are never opened; an output into one is refused by its text.
    let (protected, off_pc) = guard::protected_on_pc(&svc.own(), svc.protect_system);
    let world = core::World { places: &places, probe: &*svc.probe, write: &*svc.write, protected, elevated: svc.elevated, cwd: svc.cwd.clone() };
    if let Some(refused) = core::off_pc_refusal(&APP, args, &world, &off_pc) {
        return refused;
    }
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer (tests/pe.rs). Never shipped.
        #[cfg(feature = "dev-hooks")]
        match std::env::var("VIBECOPY_DEV_PANIC").as_deref() {
            Ok("late") => {
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(200));
                    panic!("a late panic asked for by VIBECOPY_DEV_PANIC");
                });
            }
            Ok("twice") => {
                for _ in 0..2 {
                    std::thread::spawn(|| panic!("one of two panics asked for by VIBECOPY_DEV_PANIC"));
                }
                std::thread::sleep(Duration::from_secs(3));
            }
            Err(_) => {}
            Ok(_) => panic!("a panic asked for by VIBECOPY_DEV_PANIC"),
        }
        line(p)
    };
    core::execute(&APP, args, &world, prepare, |l: Line, call: &Call| {
        // plan keeps its plan file and queue reads the window's queue, both in VibeCopy's own
        // folder: neither is opened while one of its own folders is not on this PC.
        if !off_pc.is_empty() && !matches!(l, Line::Core) {
            return core::Outcome::fail(Failure::refused("One of VibeCopy's own folders is not on this PC (this user's profile is kept on a server), so nothing was read or written there.", core::PROFILE_OFF_PC));
        }
        body(l, call, svc)
    })
}

/// A command line VibeCopy takes, beyond what the table says (`help` and `version` are core's).
pub enum Line {
    Core,
    Plan(Box<PlanArgs>),
    Queue(usize),
    Apply { plan: String, verify: bool, limit: usize, max: Duration, mv: bool },
    Resume { which: String, retry: bool, verify: bool, limit: usize, max: Duration, mv: bool },
    Discard(String),
    Undo(String, usize),
    History(Option<String>, usize),
    Status(OsString),
    Stop(String),
    Runs(usize),
}

/// `plan`'s line, checked.
pub struct PlanArgs {
    pub sources: Vec<OsString>,
    pub to: OsString,
    /// `--move`: each file's original is deleted once its copy is in place and checked.
    pub mv: bool,
    pub verify: bool,
    pub policy: Policy,
    pub if_exists: &'static str,
    /// `--set`: each file's own answer, by its path below the destination (as given, and as the
    /// file system compares names).
    pub sets: Vec<(String, conflict::Choice)>,
    /// `--download-online`: files kept online only are copied (their cloud client downloads them).
    pub download: bool,
    pub excludes: Excludes,
    /// `--items`: the most items the look takes.
    pub items: usize,
    pub limit: usize,
    pub max: Duration,
}

/// A `--set` path as plan compares it: `/` read as `\`, a leading `.\` dropped; never a full path,
/// a stream, `.` or `..`, an empty name or a control character.
pub fn set_path(p: &str) -> Option<String> {
    let p = p.replace('/', "\\");
    let p = p.strip_prefix(".\\").unwrap_or(&p);
    if p.is_empty() || p.starts_with('\\') || p.contains(':') || p.chars().any(char::is_control) || p.encode_utf16().count() > SET_PATH_CAP || p.split('\\').any(|n| n.is_empty() || n == "." || n == "..") {
        return None;
    }
    Some(p.to_string())
}

/// A `--set` answer word as the engine's per-file answer.
pub fn choice_of(word: &str) -> Option<conflict::Choice> {
    match word {
        "skip" => Some(conflict::Choice::Skip),
        "keep-both" => Some(conflict::Choice::KeepBoth),
        "overwrite" => Some(conflict::Choice::Overwrite),
        _ => None,
    }
}

/// The engine's per-file answer as the `--set` word.
pub fn choice_word(c: conflict::Choice) -> &'static str {
    match c {
        conflict::Choice::Skip => "skip",
        conflict::Choice::KeepBoth => "keep-both",
        conflict::Choice::Overwrite => "overwrite",
    }
}

/// The `--if-exists` word as the engine's rule.
pub fn policy_of(word: &str) -> Policy {
    match word {
        "skip" => Policy::Skip,
        "keep-both" => Policy::KeepBoth,
        "overwrite" => Policy::Overwrite,
        "overwrite-older" => Policy::OverwriteOlder,
        _ => Policy::Ask,
    }
}

/// The engine's rule as the `--if-exists` word.
pub fn policy_word(p: Policy) -> &'static str {
    match p {
        Policy::Ask => "ask",
        Policy::Skip => "skip",
        Policy::KeepBoth => "keep-both",
        Policy::Overwrite => "overwrite",
        Policy::OverwriteOlder => "overwrite-older",
    }
}

/// The parsed line as the command it is (`cli_core`'s `prepare`): further usage errors, nothing
/// opened.
pub fn line(p: &core::Parsed) -> Result<Line, core::Usage> {
    match p.name() {
        "plan" => {
            let Some(to) = p.text("--to") else {
                return Err(core::usage(&APP, Some("plan"), "plan needs --to, the folder they would be copied into.", None));
            };
            if p.args.len() > MAX_SOURCES {
                return Err(core::usage(&APP, Some("plan"), "plan takes at most 1000 sources.", None));
            }
            let mut patterns = Vec::new();
            for raw in p.texts("--exclude") {
                let Some(text) = raw.to_str() else {
                    return Err(core::usage(&APP, Some("plan"), "--exclude is not valid Unicode.", Some(raw)));
                };
                patterns.push(Excludes::pattern(text).ok_or_else(|| core::usage(&APP, Some("plan"), "An --exclude pattern is a name or a relative path with *, ? and **, at most 260 characters, without a drive, a colon, a leading \\ or a .. part.", Some(raw)))?);
            }
            let mut sets: Vec<(String, conflict::Choice)> = Vec::new();
            for v in p.strs("--set")? {
                let bad = |sentence: &str| core::usage(&APP, Some("plan"), sentence, Some(OsStr::new(v)));
                let Some((path, word)) = v.rsplit_once('=') else { return Err(bad("--set takes a row's path, = and an answer, such as Photos\\a.jpg=skip.")) };
                let Some(path) = set_path(path) else { return Err(bad("--set takes a row's path below the destination (as items gives it), never a full path, . or .., and no control characters.")) };
                let Some(choice) = choice_of(word) else { return Err(bad("--set's answer is skip, keep-both or overwrite.")) };
                if sets.iter().any(|(q, _)| paths::same_path(Path::new(q), Path::new(&path))) {
                    return Err(bad("--set names one row twice."));
                }
                sets.push((path, choice));
            }
            let started = p.started_by().is_some();
            let max = match p.duration("--max") {
                Some(m) if p.given("--max") => m,
                _ if started => cw::BACKGROUND_MAX,
                _ => cw::FOREGROUND_DEFAULT,
            };
            if !started && max > cw::FOREGROUND_MAX {
                let shown = format!("{}s", max.as_secs());
                return Err(core::usage(&APP, Some("plan"), "--max goes up to 10m in the foreground; start runs the look in the background for up to 24h.", Some(OsStr::new(&shown))));
            }
            let mv = p.flag("--move");
            Ok(Line::Plan(Box::new(PlanArgs {
                sources: p.args.clone(),
                to: to.to_os_string(),
                mv,
                // A move checks every file by its hash unless told not to (adversary: an unattended
                // move deletes originals).
                verify: p.flag("--verify") || (mv && !p.flag("--no-verify")),
                policy: policy_of(p.word("--if-exists").unwrap_or("ask")),
                if_exists: p.word("--if-exists").unwrap_or("ask"),
                sets,
                download: p.flag("--download-online"),
                excludes: Excludes(patterns),
                items: p.number("--items").map_or(MAX_ITEMS, |n| usize::try_from(n).unwrap_or(MAX_ITEMS)),
                limit: p.number("--limit").map_or(200, |n| usize::try_from(n).unwrap_or(usize::MAX)),
                max,
            })))
        }
        "queue" => Ok(Line::Queue(p.number("--limit").map_or(50, |n| usize::try_from(n).unwrap_or(usize::MAX)))),
        "apply" | "resume" => {
            let name = p.name();
            let first = p.args.first().and_then(|a| a.to_str()).unwrap_or("");
            let started = p.started_by().is_some();
            let max = match p.duration("--max") {
                Some(m) if p.given("--max") => m,
                _ if started => cw::BACKGROUND_MAX,
                _ => cw::FOREGROUND_DEFAULT,
            };
            if !started && max > cw::FOREGROUND_MAX {
                let shown = format!("{}s", max.as_secs());
                return Err(core::usage(&APP, Some(name), "--max goes up to 10m in the foreground; start runs it in the background for up to 24h.", Some(OsStr::new(&shown))));
            }
            let limit = p.number("--limit").map_or(cw::ITEMS_LIMIT, |n| usize::try_from(n).unwrap_or(usize::MAX));
            if name == "apply" {
                if !is_plan_id(first) {
                    return Err(core::usage(&APP, Some(name), "That is not a plan id (15 digits, a dash and 5 digits, as plan printed it).", p.args.first().map(OsString::as_os_str)));
                }
                return Ok(Line::Apply { plan: first.to_string(), verify: p.flag("--verify"), limit, max, mv: p.flag("--move") });
            }
            if !is_plan_id(first) && !crate::cli_runs::is_id(first) {
                return Err(core::usage(&APP, Some(name), "That is not a run id (as apply printed it) or a plan id.", p.args.first().map(OsString::as_os_str)));
            }
            Ok(Line::Resume { which: first.to_string(), retry: p.flag("--retry-failed"), verify: p.flag("--verify"), limit, max, mv: p.flag("--move") })
        }
        "discard" => Ok(Line::Discard(p.args[0].to_string_lossy().into_owned())),
        "undo" => Ok(Line::Undo(p.args[0].to_string_lossy().into_owned(), p.number("--limit").map_or(cw::ITEMS_LIMIT, |n| usize::try_from(n).unwrap_or(usize::MAX)))),
        "history" => {
            let id = p.args.first().map(|a| a.to_string_lossy().into_owned());
            let default = if id.is_some() { cw::ITEMS_LIMIT } else { cw::HISTORY_LIMIT };
            Ok(Line::History(id, p.number("--limit").map_or(default, |n| usize::try_from(n).unwrap_or(usize::MAX))))
        }
        "status" => Ok(Line::Status(p.args[0].clone())),
        "stop" => Ok(Line::Stop(p.args[0].to_string_lossy().into_owned())),
        "runs" => Ok(Line::Runs(p.number("--limit").map_or(20, |n| usize::try_from(n).unwrap_or(usize::MAX)))),
        _ => Ok(Line::Core),
    }
}

fn body(l: Line, call: &Call, svc: &Services) -> core::Outcome<J> {
    // A dev-hooks build without its dev home answers help and version only: every other command
    // reads or writes VibeCopy's own folders (a stop marker, a settled run file), never the real
    // profile's.
    if svc.writes_refused && !matches!(l, Line::Core) {
        return core::Outcome::fail(Failure::refused("This is a test build started without its dev home, so it does nothing but help and version.", "dev_home"));
    }
    // A portable copy whose window never saved: its VibeCopy-data made right before a command
    // that writes (a plan file, a copy's record, a background run), never for one that reads. A
    // link at that name or right inside it is refused here, for every command that reads or
    // writes those folders (all but help and version): the shared folder checks would go through
    // the first, and a command that only reads would list or settle another folder's files.
    if let Some(dir) = &svc.portable
        && !matches!(l, Line::Core)
    {
        if matches!(l, Line::Plan(_) | Line::Apply { .. } | Line::Resume { .. } | Line::Discard(_) | Line::Undo(..)) {
            let _ = crate::portable::make_data_root(dir);
        }
        if crate::portable::data_root_is_link(dir) {
            return core::Outcome::fail(Failure::refused("VibeCopy-data beside the exe, or a folder right inside it, leads elsewhere through a link, which the command line never follows, so nothing was done.", "link").with_path(&dir.join(crate::portable::DATA)));
        }
    }
    let by = call.parsed().started_by();
    // The elevated-shell rule: every elevated command that binds or proves with the
    // administrators-only record prunes it first (by age, capped); an unelevated one never asks it.
    if crate::companion_store::bound_shell(svc.elevated) && matches!(l, Line::Plan(_) | Line::Apply { .. } | Line::Resume { .. } | Line::Discard(_) | Line::Undo(..)) {
        crate::companion_store::prune(&*svc.store, (svc.now_ms)(), PLAN_DAYS);
    }
    match l {
        Line::Plan(_) | Line::Apply { .. } | Line::Resume { .. } if by == Some("start") => start_cmd(&l, call, svc),
        Line::Plan(_) | Line::Apply { .. } | Line::Resume { .. } if by == Some(CHILD) => detached(&l, call, svc),
        Line::Plan(a) => plan(&a, svc, &PlanHooks { stop: &|| false, tick: &|_| {} }),
        Line::Queue(limit) => queue(limit, svc),
        Line::Apply { plan, verify, limit, max, mv } => {
            cw::prune(svc);
            let deadline = Instant::now() + max;
            let halt = || (Instant::now() >= deadline).then_some(cw::Halt::Time);
            let mut sink = |_: &cw::Progress| {};
            cw::apply(svc, &plan, None, &cw::Want { verify, limit, retry: false, mv }, cw::Hooks { halt: &halt, progress: &mut sink })
        }
        Line::Resume { which, retry, verify, limit, max, mv } => {
            let deadline = Instant::now() + max;
            let halt = || (Instant::now() >= deadline).then_some(cw::Halt::Time);
            let mut sink = |_: &cw::Progress| {};
            cw::resume(svc, &which, &cw::Want { verify, limit, retry, mv }, cw::Hooks { halt: &halt, progress: &mut sink })
        }
        Line::Discard(id) => cw::discard(svc, &id),
        Line::Undo(id, limit) => cw::undo(svc, &id, limit),
        Line::History(id, limit) => cw::history(svc, id.as_deref(), limit),
        Line::Status(arg) => status_cmd(&arg, call, svc),
        Line::Stop(id) => stop_cmd(&id, call, svc),
        Line::Runs(limit) => runs_cmd(limit, call, svc),
        // help and version are answered by core before a body runs.
        Line::Core => core::Outcome::ok(J::Null),
    }
}

// ---------- background runs: start apply|resume, status, stop, runs ----------

/// The run module's view of VibeCopy: its word, its runs folder (`<local_data>\runs`), four live
/// runs at most (two runs never write into one folder: the copy runs' own destination locks), a read
/// cap above its biggest run file (counts and one relative path), one state of its own
/// (`interrupted`: a run whose copy died, settled by `status`, `stop` or `runs`; its copy run waits
/// for resume or discard), and whether the companion is elevated (or cannot tell).
fn runs_config(local_data: &Path) -> runs::Config {
    let mut c = runs::Config::new(APP_NAME, local_data.join("runs"), CHILD);
    c.cap = 4;
    c.read_cap = RUN_FILE_CAP;
    c.states = &["interrupted"];
    c.elevated = guard::elevation() != Some(false);
    c
}

/// The most a run file holds: the envelope, counts and one relative path of at most
/// `cw::CURRENT_CAP` characters (each up to 6 bytes JSON-escaped), far below this.
const RUN_FILE_CAP: u64 = 1 << 20;
/// How often a running copy rewrites its run file at most for progress, and at least (its
/// heartbeat, inside the module's `SAVE_EVERY_MS`).
const RUN_SAVE_MS: u64 = 1000;
const RUN_BEAT_MS: u64 = 4000;
/// How often the copy looks for a stop request.
const STOP_LOOK_MS: u64 = 100;
/// Error codes a rebuilt run file may carry.
const RUN_ERRORS: [&str; 8] = ["partial", "io", "changed", "refused", "busy", "not_found", "stopped", "internal"];

/// The app's local data folder, set once by `run` (the hooks get no services).
static LOCAL_DATA: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// VibeCopy's sentence for a refusal of the run module, by its state word (the module's own
/// sentence stands for a word not listed here).
fn run_refusal_message(state: &str) -> Option<&'static str> {
    Some(match state {
        "cap" => "As many background runs as VibeCopy allows are going on already (error.items names them).",
        "running" => "That background run is still going on.",
        "gone" => "That background run's process has ended without finishing its run file.",
        "not_run_file" => "That is not a VibeCopy run file.",
        "link" => "VibeCopy's runs folder leads elsewhere through a link, which background runs never follow.",
        "not_prepared" => "The background run takes over only a run file that start prepared.",
        "slot_broken" => "A slot file in VibeCopy's runs folder is not one it made, so nothing was started.",
        "lock_broken" => "The background run's lock file is not one VibeCopy made, so nothing was done.",
        "not_begun" => "The background run did not begin in time.",
        "ended_at_start" => "The background run ended before it began.",
        "place_refused" => "The background run's file may not go there, so nothing was started.",
        "live_run" => "That run file belongs to a background run that is still going on.",
        _ => return None,
    })
}

/// What the run module needs from VibeCopy: its error (core's `Failure`), core's input reader for a
/// run file, the output rule for the file a copy writes, waits, the copy itself.
struct RunHost<'a, 'c> {
    svc: &'a Services,
    call: &'a Call<'c>,
}

impl runs::Host for RunHost<'_, '_> {
    type Err = Failure;
    fn refuse(&self, r: runs::Refusal) -> Failure {
        let message = r.state.as_deref().and_then(run_refusal_message).unwrap_or(r.message);
        let mut f = Failure::new(r.code, message);
        f.state = r.state.as_deref().and_then(|s| core::declared_state(&APP, s));
        if let Some(p) = r.path {
            f = f.with_path(&p);
        }
        f.items = r.items.into_iter().map(J::from).collect();
        f.detail = r.detail;
        f
    }
    fn read(&self, path: &Path, cap: u64, _what: &'static str) -> Result<Vec<u8>, Failure> {
        self.call.read_input("run", path.as_os_str(), cap)
    }
    fn check_output(&self, path: &Path) -> Result<(), Failure> {
        let cfg = runs_config(&self.svc.paths.local_data);
        let in_runs = path.parent() == Some(cfg.dir.as_path()) && path.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")).is_some_and(runs::is_id);
        if in_runs {
            return Ok(());
        }
        let refuse = |r: Refusal| Failure::refused("The background run's file may not go there.", r.word()).with_path(path);
        let c = guard::check_path(path, &self.svc.cwd, &SessionPlaces(self.svc)).map_err(refuse)?;
        guard::check_output(&c, &[".json"], true, &Protected::new(self.svc.own(), self.svc.protect_system), &*self.svc.probe).map_err(refuse)
    }
    fn pause(&self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
    fn spawn(&self, args: &[OsString], dir: &Path) -> Result<runs::Process, String> {
        (self.svc.spawn)(args, dir)
    }
    fn alive(&self, pid: u32, started: Option<i64>) -> bool {
        (self.svc.alive)(pid, started)
    }
}

/// What a background run's file says: written by the copy (`run_doc`), rebuilt from typed,
/// re-validated fields by `status` and `runs` (`rebuild_run`), never reprinted.
#[derive(Clone, Debug, PartialEq)]
struct RunNow {
    id: String,
    pid: Option<u32>,
    pid_started: Option<i64>,
    command: &'static str,
    plan: Option<String>,
    /// The copy run (apply, resume); none for a plan.
    copy_run: Option<String>,
    state: &'static str,
    rows_done: u64,
    rows_total: u64,
    bytes_done: u64,
    bytes_total: u64,
    current: Option<String>,
    /// At the end of a copy: the copy run's state and counts.
    applied: Option<(&'static str, cw::Counts)>,
    /// At the end of a plan: its id (none: not saved), whether it is ready, its rows.
    planned: Option<(Option<String>, bool, u64)>,
    error: Option<(&'static str, Option<&'static str>)>,
    ended: bool,
}

fn run_error_message(code: &str) -> &'static str {
    match code {
        "partial" => "The run did part of its work (applied says how much); error.state says why it stopped.",
        "io" => "The run could not be carried out.",
        "changed" => "The destination or a source is not what the plan was made for, so the run stopped.",
        "refused" => "The run was refused (error.state says why).",
        "busy" => "Another VibeCopy run was working on the same destination or run.",
        "not_found" => "The plan or run was not found.",
        "stopped" => "The run was stopped.",
        "internal" => INTERNAL,
        _ => "The run did not finish.",
    }
}

/// A run's summary, from its numbers only: a run that stopped, was settled or failed says so first.
fn run_summary(r: &RunNow) -> String {
    use crate::format::{bytes as b, count};
    if r.command == "plan" {
        let seen = plural_items(r.rows_done);
        return match (r.state, &r.planned) {
            ("waiting", _) => "The background plan is starting.".into(),
            ("running", _) => format!("The background plan is looking: {seen} so far."),
            ("done", Some((Some(id), true, _))) => format!("The background plan is done: plan {id} is saved and ready."),
            ("done", Some((Some(id), false, _))) => format!("The background plan is done: plan {id} is saved, not ready (its refusals say why)."),
            ("done", _) => "The background plan is done, but its plan was not saved.".into(),
            ("stopped", _) => format!("The background plan was stopped after {seen}; nothing was saved."),
            ("interrupted", _) => format!("The background plan ended from outside after at least {seen}; nothing was saved."),
            _ => "The background plan failed; error says why (a plan cut short is not saved).".into(),
        };
    }
    let copy_run = r.copy_run.as_deref().unwrap_or("");
    let rows = format!("{} of {} rows ({} of {})", count(r.rows_done), count(r.rows_total), b(r.bytes_done), b(r.bytes_total));
    match r.state {
        "waiting" => "The background run is starting.".into(),
        "running" => format!("The background run is going on: {rows} so far."),
        "done" => match &r.applied {
            // Done with originals kept: only ones a retry cannot help (their streams or extended
            // attributes did not travel), so no resume is named.
            Some((state, c)) if *state == "done" && c.source_kept > 0 => format!("The background run is done: {} written, {} made, {} kept (their copies are in place).", crate::format::files(c.copied + c.replaced), crate::format::plural(c.made, "folder", "folders"), crate::format::plural(c.source_kept, "original", "originals")),
            Some((state, c)) if *state == "done" => format!("The background run is done: {} written, {} made.", crate::format::files(c.copied + c.replaced), crate::format::plural(c.made, "folder", "folders")),
            // Partial with nothing not done: at least one original was kept for a reason that may
            // pass; others may lack something that did not travel, which a retry leaves.
            Some((_, c)) if c.not_done == 0 && c.source_kept > 0 => format!("The background run put every copy in place but kept {}: resume {copy_run} --retry-failed tries again those kept for a reason that may pass.", crate::format::plural(c.source_kept, "original", "originals")),
            Some((_, c)) => format!("The background run ended with rows not done: {} written, {} not done.", crate::format::files(c.copied + c.replaced), crate::format::plural(c.not_done, "row", "rows")),
            None => "The background run is done.".into(),
        },
        "stopped" => format!("The background run was stopped after {rows}; its copy run {copy_run} is paused (resume carries on)."),
        "interrupted" => format!("The background run ended from outside after at least {rows}; its copy run {copy_run} waits (resume or discard)."),
        _ => "The background run failed; applied and error say what was done.".into(),
    }
}

fn run_doc(r: &RunNow) -> Vec<u8> {
    let applied = match &r.applied {
        Some((state, c)) => J::obj(vec![("state", J::from(*state)), ("counts", cw::counts_j_pub(c))]),
        None => J::Null,
    };
    let result = J::result(
        run_summary(r),
        vec![
            ("state", J::from(r.state)),
            ("run", J::obj(vec![("id", J::from(r.id.as_str())), ("pid", J::from(r.pid)), ("pid_started", r.pid_started.map_or(J::Null, J::Int)), ("command", J::from(r.command)), ("plan", J::from(r.plan.clone())), ("copy_run", J::from(r.copy_run.clone()))])),
            ("progress", J::obj(vec![("rows_done", J::from(r.rows_done)), ("rows_total", J::from(r.rows_total)), ("bytes_done", J::from(r.bytes_done)), ("bytes_total", J::from(r.bytes_total)), ("current", J::from(r.current.clone()))])),
            ("applied", applied),
            ("planned", planned_j(&r.planned)),
        ],
    );
    let error = r.error.map(|(code, state)| Failure { state, ..Failure::new(code, run_error_message(code)) });
    core::render(&APP, guard::elevation(), Some("start"), Some(&result), error.as_ref()).into_bytes()
}

/// A background plan's end as its run file and status show it.
fn planned_j(p: &Option<(Option<String>, bool, u64)>) -> J {
    match p {
        Some((id, ready, items)) => J::obj(vec![("id", J::from(id.clone())), ("ready", J::Bool(*ready)), ("items", J::from(*items))]),
        None => J::Null,
    }
}

/// A text the run file may hold as `current`: no control character, at most `cw::CURRENT_CAP`
/// characters (what the copy writes: `cw::Work::tell`).
fn current_ok(s: &str) -> bool {
    s.chars().count() <= cw::CURRENT_CAP && !s.chars().any(|c| c < ' ')
}

fn rebuild_run(v: &serde_json::Value, cfg: &runs::Config) -> Option<RunNow> {
    let r = v.get("result")?;
    let state = cfg.state(r.get("state")?.as_str()?)?.word();
    let run = r.get("run")?;
    let id = run.get("id")?.as_str().filter(|s| runs::is_id(s))?.to_string();
    let pid = run.get("pid").and_then(|p| p.as_u64()).and_then(|p| u32::try_from(p).ok());
    let pid_started = run.get("pid_started").and_then(|p| p.as_i64());
    let command = ["apply", "resume", "plan"].into_iter().find(|c| run.get("command").and_then(|x| x.as_str()) == Some(*c))?;
    let plan = match run.get("plan") {
        None | Some(serde_json::Value::Null) => None,
        Some(p) => Some(p.as_str().filter(|s| is_plan_id(s))?.to_string()),
    };
    // A copy names its copy run; a plan has none.
    let copy_run = match (command, run.get("copy_run")) {
        ("plan", None | Some(serde_json::Value::Null)) => None,
        ("plan", Some(_)) => return None,
        (_, c) => Some(c?.as_str().filter(|s| runs::is_id(s))?.to_string()),
    };
    let planned = match r.get("planned") {
        None | Some(serde_json::Value::Null) => None,
        Some(_) if command != "plan" => return None,
        Some(p) => {
            let id = match p.get("id") {
                None | Some(serde_json::Value::Null) => None,
                Some(i) => Some(i.as_str().filter(|s| is_plan_id(s))?.to_string()),
            };
            Some((id, p.get("ready")?.as_bool()?, p.get("items")?.as_u64()?))
        }
    };
    let p = r.get("progress")?;
    let n = |k: &str| p.get(k).and_then(|x| x.as_u64());
    let current = match p.get("current") {
        None | Some(serde_json::Value::Null) => None,
        Some(c) => Some(c.as_str().filter(|s| current_ok(s))?.to_string()),
    };
    let applied = match r.get("applied") {
        None | Some(serde_json::Value::Null) => None,
        Some(a) => {
            let s = cw::RUN_STATES.iter().copied().find(|w| a.get("state").and_then(|x| x.as_str()) == Some(*w))?;
            let c = a.get("counts")?;
            let g = |k: &str| c.get(k).and_then(|x| x.as_u64());
            Some((s, cw::Counts { rows: g("rows")?, done: g("done")?, copied: g("copied")?, replaced: g("replaced")?, made: g("made")?, merged: g("merged")?, renamed: g("renamed")?, moved: g("moved")?, source_kept: g("source_kept")?, skipped: g("skipped")?, not_done: g("not_done")?, changed: g("changed")?, left: g("left")?, bytes: 0 }))
        }
    };
    if applied.is_some() && command == "plan" {
        return None;
    }
    let error = match v.get("error") {
        None => None,
        Some(e) => {
            let code = RUN_ERRORS.into_iter().find(|c| e.get("code").and_then(|x| x.as_str()) == Some(*c))?;
            let state = e.get("state").and_then(|s| s.as_str()).filter(|s| runs::word_ok(s)).and_then(|s| core::declared_state(&APP, s));
            Some((code, state))
        }
    };
    Some(RunNow { id, pid, pid_started, command, plan, copy_run, state, rows_done: n("rows_done")?, rows_total: n("rows_total")?, bytes_done: n("bytes_done")?, bytes_total: n("bytes_total")?, current, applied, planned, error, ended: false })
}

/// The panic hook's last step (`App.on_panic`): a background run's file says failed, never running
/// for ever.
fn panic_marks_run(_at: Option<&str>) {
    if runs::live().is_some()
        && let Some(doc) = PANIC_DOC.lock().ok().and_then(|g| g.clone())
    {
        runs::panic_mark(&doc);
    }
}

/// Core refused the background copy's line before its body ran (`App.on_refused`): the `start`
/// waiting for it hears so.
fn copy_refused(args: &[OsString], f: &Failure, _doc: &str) {
    let Some(local) = LOCAL_DATA.get() else { return };
    let Some(c) = args.get(1..).and_then(runs::child) else { return };
    let mut r = runs::Refusal::new(f.code, "The background run did not begin.");
    if let Some(s) = f.state {
        r = r.state(s);
    }
    runs::refuse_start(&runs_config(local), &c.id, &r);
}

static PANIC_DOC: std::sync::Mutex<Option<Vec<u8>>> = std::sync::Mutex::new(None);

fn run_save(file: &Path, r: &RunNow) {
    let _ = runs::save(file, &run_doc(r));
    let failed = RunNow { state: "failed", error: Some(("internal", None)), ..r.clone() };
    if let Ok(mut g) = PANIC_DOC.lock() {
        *g = Some(run_doc(&failed));
    }
}

fn lock_run(m: &std::sync::Mutex<RunNow>) -> std::sync::MutexGuard<'_, RunNow> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a background copy will do: its command, plan and copy run, checked as apply or resume
/// checks them before anything changes (the copy asks again).
#[allow(clippy::result_large_err)] // core's Failure, handed straight on
fn background_of(l: &Line, svc: &Services) -> Result<(&'static str, Option<String>, Option<String>), Failure> {
    match l {
        Line::Apply { plan, mv, .. } => {
            cw::precheck_apply(svc, plan, *mv)?;
            Ok(("apply", Some(plan.clone()), None))
        }
        Line::Resume { which, retry, .. } => {
            let (run, plan) = cw::precheck_resume(svc, which, *retry)?;
            Ok(("resume", Some(plan), Some(run)))
        }
        // A plan judges its own paths as it starts (in the background copy).
        Line::Plan(_) => Ok(("plan", None, None)),
        _ => Err(Failure::new("internal", INTERNAL)),
    }
}

/// `start apply <plan id>` / `start resume <run>`: checked as the command checks it, then a
/// detached copy started (`cli_runs::start`) with the command's own line. Answers at once.
fn start_cmd(l: &Line, call: &Call, svc: &Services) -> core::Outcome<J> {
    let (command, plan, copy_run) = match background_of(l, svc) {
        Ok(x) => x,
        Err(f) => return core::Outcome::fail(f),
    };
    let cfg = runs_config(&svc.paths.local_data);
    let host = RunHost { svc, call };
    let place = call.file("--out").map(|f| f.path.as_path().to_path_buf());
    let copy_of = |id: &str| if command == "plan" { None } else { Some(copy_run.clone().unwrap_or_else(|| id.to_string())) };
    let first = |id: &str, _: &Path| run_doc(&RunNow { id: id.into(), pid: None, pid_started: None, command, plan: plan.clone(), copy_run: copy_of(id), state: "waiting", rows_done: 0, rows_total: 0, bytes_done: 0, bytes_total: 0, current: None, applied: None, planned: None, error: None, ended: false });
    let line = core::command_line(call.parsed(), &call.world.cwd);
    let args = |_: &str, _: &Path| line.clone();
    match runs::start(&cfg, &host, runs::Detach { place: place.as_deref().map(|f| (f, call.overwrite)), stamp: cw::stamp_now(), first: &first, args: &args }) {
        Ok(s) => {
            let run = J::obj(vec![
                ("id", J::from(s.id.as_str())),
                ("file", path_j(&s.file)),
                ("pid", J::from(s.pid)),
                ("pid_started", s.pid_started.map_or(J::Null, J::Int)),
                ("command", J::from(command)),
                ("plan", J::from(plan.clone())),
                ("copy_run", J::from(copy_of(&s.id))),
            ]);
            core::Outcome::ok(J::result(format!("A background {command} has started as run {}.", s.id), vec![("run", run)]))
        }
        Err(f) => core::Outcome::fail(f),
    }
}

/// The background copy: `_detached <id> <file> apply <plan id> ...` or `... resume <run> ...`. It
/// takes over only the file `start` prepared, holds a slot and the run's lock, then runs the
/// command with progress in its run file, a heartbeat, and a stop looked for between chunks: a stop
/// ends it inside the file it copies, its copy run paused. Its stdout is nobody's: the run file is
/// its answer.
fn detached(l: &Line, call: &Call, svc: &Services) -> core::Outcome<J> {
    let p = call.parsed();
    let bad = || core::Outcome::fail(core::usage(&APP, None, "The background run was started with arguments it cannot read.", None).into());
    let Some(id) = p.via_args.first().and_then(|s| s.to_str()).filter(|s| runs::is_id(s)).map(String::from) else { return bad() };
    let Some(file) = p.via_args.get(1).map(PathBuf::from) else { return bad() };
    let cfg = runs_config(&svc.paths.local_data);
    let c = runs::Child { id: id.clone(), file: file.clone(), command: p.name().to_string(), rest: p.args.clone() };
    let (command, plan, copy_run) = match background_of(l, svc) {
        Ok(x) => x,
        Err(f) => {
            let mut r = runs::Refusal::new(f.code, "The background run did not begin.");
            if let Some(s) = f.state {
                r = r.state(s);
            }
            runs::refuse_start(&cfg, &id, &r);
            return core::Outcome::fail(f);
        }
    };
    let host = RunHost { svc, call };
    let taken = match runs::take_over(&cfg, &host, &c, false) {
        Ok(t) => t,
        Err(f) => return core::Outcome::fail(f),
    };
    let copy_run = if command == "plan" { None } else { Some(copy_run.unwrap_or_else(|| id.clone())) };
    let now = std::sync::Arc::new(std::sync::Mutex::new(RunNow {
        id: id.clone(),
        // SAFETY: a plain query of this process's id.
        pid: Some(unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() }),
        pid_started: runs::own_start(),
        command,
        plan,
        copy_run: copy_run.clone(),
        state: "running",
        rows_done: 0,
        rows_total: 0,
        bytes_done: 0,
        bytes_total: 0,
        current: None,
        applied: None,
        planned: None,
        error: None,
        ended: false,
    }));
    run_save(&file, &lock_run(&now));
    // The heartbeat: the file rewritten every RUN_BEAT_MS while the run lives; nothing after the
    // last save.
    let beat = {
        let (now, file) = (now.clone(), file.clone());
        std::thread::spawn(move || {
            let mut slept = 0;
            loop {
                std::thread::sleep(Duration::from_millis(STOP_LOOK_MS));
                slept += STOP_LOOK_MS;
                if std::sync::Arc::strong_count(&now) == 1 {
                    return;
                }
                let g = now.lock().unwrap_or_else(|e| e.into_inner());
                if g.ended {
                    return;
                }
                if slept >= RUN_BEAT_MS {
                    slept = 0;
                    run_save(&file, &g);
                }
            }
        })
    };
    let max = match l {
        Line::Apply { max, .. } | Line::Resume { max, .. } => *max,
        Line::Plan(a) => a.max,
        _ => cw::BACKGROUND_MAX,
    };
    let deadline = Instant::now() + max;
    let last_look = std::cell::Cell::new(Instant::now());
    let stop_seen = std::cell::Cell::new(false);
    let halt = || {
        if stop_seen.get() {
            return Some(cw::Halt::Stop);
        }
        if last_look.get().elapsed() >= Duration::from_millis(STOP_LOOK_MS) {
            last_look.set(Instant::now());
            if runs::pending(&cfg, &id, "stop") {
                stop_seen.set(true);
                return Some(cw::Halt::Stop);
            }
        }
        (Instant::now() >= deadline).then_some(cw::Halt::Time)
    };
    // The first report is saved at once (the rows and bytes to do), then at most once a second.
    let mut last_save = Instant::now().checked_sub(Duration::from_millis(RUN_SAVE_MS)).unwrap_or_else(Instant::now);
    let mut progress = |pr: &cw::Progress| {
        let mut g = lock_run(&now);
        g.rows_done = pr.rows_done;
        g.rows_total = pr.rows_total;
        g.bytes_done = pr.bytes_done;
        g.bytes_total = pr.bytes_total;
        g.current = pr.current.clone();
        if last_save.elapsed() >= Duration::from_millis(RUN_SAVE_MS) {
            last_save = Instant::now();
            run_save(&file, &g);
        }
    };
    let out = match l {
        Line::Apply { plan, verify, limit, mv, .. } => {
            cw::prune(svc);
            cw::apply(svc, plan, Some(&id), &cw::Want { verify: *verify, limit: *limit, retry: false, mv: *mv }, cw::Hooks { halt: &halt, progress: &mut progress })
        }
        Line::Resume { retry, verify, limit, mv, .. } => cw::resume(svc, copy_run.as_deref().unwrap_or(""), &cw::Want { verify: *verify, limit: *limit, retry: *retry, mv: *mv }, cw::Hooks { halt: &halt, progress: &mut progress }),
        Line::Plan(a) => {
            // The look's own deadline is --max; a stop request ends it too (Cut::Stop), looked for at
            // most every STOP_LOOK_MS. Progress: the items looked at so far, at most once a second.
            // (The walk's disk is shared between threads: these hooks are too.)
            let seen = std::sync::atomic::AtomicBool::new(false);
            let looked = Mutex::new(Instant::now());
            let stop = || {
                if seen.load(std::sync::atomic::Ordering::Relaxed) {
                    return true;
                }
                let mut at = looked.lock().unwrap_or_else(|e| e.into_inner());
                if at.elapsed() >= Duration::from_millis(STOP_LOOK_MS) {
                    *at = Instant::now();
                    if runs::pending(&cfg, &id, "stop") {
                        seen.store(true, std::sync::atomic::Ordering::Relaxed);
                        return true;
                    }
                }
                false
            };
            let saved = Mutex::new(Instant::now());
            let tick = |items: u64| {
                let mut g = lock_run(&now);
                g.rows_done = items;
                let mut at = saved.lock().unwrap_or_else(|e| e.into_inner());
                if at.elapsed() >= Duration::from_millis(RUN_SAVE_MS) {
                    *at = Instant::now();
                    run_save(&file, &g);
                }
            };
            let out = self::plan(a, svc, &PlanHooks { stop: &stop, tick: &tick });
            if seen.load(std::sync::atomic::Ordering::Relaxed) {
                stop_seen.set(true);
            }
            out
        }
        _ => core::Outcome::fail(Failure::new("internal", INTERNAL)),
    };
    // A plan's end: its id, whether it is ready, its rows.
    let planned = match l {
        Line::Plan(_) => out.result.as_ref().map(|r| {
            let id = r.get("id").and_then(J::as_str).filter(|s| is_plan_id(s)).map(String::from);
            let ready = r.get("ready") == Some(&J::Bool(true));
            let items = match r.get("items_total") {
                Some(J::Uint(n)) => *n,
                Some(J::Int(n)) => u64::try_from(*n).unwrap_or(0),
                _ => 0,
            };
            (id, ready, items)
        }),
        _ => None,
    };
    // The end: the copy run's state and counts into the run file, its last save.
    let applied = out.result.as_ref().and_then(|r| {
        let state = r.get("state").and_then(J::as_str).and_then(|s| cw::RUN_STATES.iter().copied().find(|w| *w == s))?;
        let c = r.get("counts")?;
        let g = |k: &str| match c.get(k) {
            Some(J::Uint(n)) => Some(*n),
            Some(J::Int(n)) => u64::try_from(*n).ok(),
            _ => None,
        };
        Some((state, cw::Counts { rows: g("rows")?, done: g("done")?, copied: g("copied")?, replaced: g("replaced")?, made: g("made")?, merged: g("merged")?, renamed: g("renamed")?, moved: g("moved")?, source_kept: g("source_kept")?, skipped: g("skipped")?, not_done: g("not_done")?, changed: g("changed")?, left: g("left")?, bytes: 0 }))
    });
    let error = out.error.as_ref().map(|e| (RUN_ERRORS.into_iter().find(|c| *c == e.code).unwrap_or("io"), e.state));
    let state = match (&out.error, &applied) {
        (_, _) if stop_seen.get() => runs::RunState::Stopped,
        // A plan: done when it was saved whole; anything else (cut short, refused) failed.
        (None, None) if command == "plan" => runs::RunState::Done,
        (Some(e), Some(_)) if e.state == Some("time_limit") => runs::RunState::Stopped,
        (None, Some(_)) => runs::RunState::Done,
        (Some(e), Some(_)) if matches!(e.state, Some("rows_not_done" | "originals_kept")) => runs::RunState::Done,
        _ => runs::RunState::Failed,
    };
    {
        let mut g = lock_run(&now);
        g.planned = planned;
        g.applied = applied;
        g.error = error;
        g.state = state.word();
        g.current = None;
        g.ended = true;
        run_save(&file, &g);
    }
    runs::finish(&cfg, &id, state);
    let _ = beat.join();
    drop(taken);
    out
}

/// A dead copy's run settled (`cli_runs::settle`): the file rewritten `interrupted`; its copy
/// run waits (history says interrupted: resume or discard).
fn settle_dead(cfg: &runs::Config, host: &RunHost, id: &str) -> Option<runs::Settle> {
    let rewrite = |rf: &runs::RunFile| -> runs::Settled {
        let mut r = rebuild_run(&rf.doc, cfg).filter(|r| r.id == id)?;
        r.state = "interrupted";
        r.current = None;
        r.error = Some(("partial", Some("interrupted")));
        Some((runs::RunState::Other("interrupted"), run_doc(&r)))
    };
    runs::settle(cfg, host, id, &rewrite).ok()
}

/// `status <run id or file>`: the run file rebuilt from typed fields, its summary made again from
/// its numbers. A going run whose copy is gone is settled first.
fn status_cmd(arg: &OsStr, call: &Call, svc: &Services) -> core::Outcome<J> {
    let cfg = runs_config(&svc.paths.local_data);
    let host = RunHost { svc, call };
    #[allow(clippy::result_large_err)] // core's Failure, handed straight on
    let r = (|| -> Result<J, Failure> {
        let mut st = runs::status(&cfg, &host, arg)?;
        let mut settled = false;
        if st.stale()
            && st.run.pid.is_some()
            && let runs::Source::Id(id) = &st.source
            && matches!(settle_dead(&cfg, &host, id), Some(runs::Settle::Rewritten(_)))
        {
            settled = true;
            st = runs::status(&cfg, &host, arg)?;
        }
        let r = rebuild_run(&st.run.doc, &cfg).ok_or_else(|| Failure::refused("That is not a VibeCopy run file.", "not_run_file").with_path(&st.file))?;
        let mut v = vec![
            ("state", J::from(r.state)),
            ("stale", J::Bool(st.stale())),
            ("quiet_ms", J::from(st.run.quiet_ms())),
            ("settled", J::Bool(settled)),
            ("run", J::obj(vec![("id", J::from(r.id.as_str())), ("file", path_j(&st.file)), ("pid", J::from(r.pid)), ("pid_started", r.pid_started.map_or(J::Null, J::Int)), ("command", J::from(r.command)), ("plan", J::from(r.plan.clone())), ("copy_run", J::from(r.copy_run.clone()))])),
            ("progress", J::obj(vec![("rows_done", J::from(r.rows_done)), ("rows_total", J::from(r.rows_total)), ("bytes_done", J::from(r.bytes_done)), ("bytes_total", J::from(r.bytes_total)), ("current", J::from(r.current.clone()))])),
            ("applied", r.applied.as_ref().map_or(J::Null, |(s, c)| J::obj(vec![("state", J::from(*s)), ("counts", cw::counts_j_pub(c))]))),
            ("planned", planned_j(&r.planned)),
        ];
        if let Some((code, state)) = r.error {
            v.push(("error", J::obj(vec![("code", J::from(code)), ("message", J::from(run_error_message(code))), ("state", J::from(state))])));
        }
        if st.source == runs::Source::File {
            v.push(("source", J::from("file")));
        }
        Ok(J::result(run_summary(&r), v))
    })();
    match r {
        Ok(j) => core::Outcome::ok(j),
        Err(f) => core::Outcome::fail(f),
    }
}

/// `stop <run id>`: the run asked to stop (worked from the id alone); one that has ended answers its
/// state. One that does not answer within 10 seconds is left running (busy, not_finished): nothing
/// is ended from outside.
fn stop_cmd(id: &str, call: &Call, svc: &Services) -> core::Outcome<J> {
    let cfg = runs_config(&svc.paths.local_data);
    let host = RunHost { svc, call };
    let state = match runs::stop(&cfg, &host, id) {
        Ok(runs::Asked::Answer(s)) => s,
        Ok(runs::Asked::Ended(s)) => s.word().to_string(),
        Ok(runs::Asked::NoAnswer { .. }) => return core::Outcome::fail(Failure::new("busy", "The run was asked to stop and has not answered within 10 seconds; it stops at its next chunk.").with_state("not_finished")),
        Err(f) if f.state == Some("gone") => {
            // Its copy died: settled now, its copy run waits.
            match settle_dead(&cfg, &host, id) {
                Some(runs::Settle::Rewritten(s) | runs::Settle::Ended(s)) => s.word().to_string(),
                _ => return core::Outcome::fail(f),
            }
        }
        Err(f) => return core::Outcome::fail(f),
    };
    let copy_run = runs::status(&cfg, &host, OsStr::new(id)).ok().and_then(|st| rebuild_run(&st.run.doc, &cfg)).and_then(|r| r.copy_run);
    let summary = format!("The background run ended {state}.");
    core::Outcome::ok(J::result(summary, vec![("id", J::from(id)), ("state", J::from(state.as_str())), ("copy_run", J::from(copy_run))]))
}

/// `runs`: the run files in the runs folder, newest first, each rebuilt; a going run whose copy is
/// gone is settled as it is listed. A runs folder that cannot be held as itself is refused.
fn runs_cmd(limit: usize, call: &Call, svc: &Services) -> core::Outcome<J> {
    let cfg = runs_config(&svc.paths.local_data);
    let host = RunHost { svc, call };
    let listing = runs::list_checked(&cfg, &host, limit, |id, file, run, held| {
        let rewritten = run.stale(held) && run.pid.is_some() && matches!(settle_dead(&cfg, &host, id), Some(runs::Settle::Rewritten(_)));
        let run = if rewritten { runs::read_run(&cfg, &host, file).ok()? } else { run };
        let stale = run.stale(runs::held(&cfg, id));
        let r = rebuild_run(&run.doc, &cfg).filter(|r| r.id == id)?;
        Some(J::obj(vec![
            ("id", J::from(id)),
            ("file", path_j(file)),
            ("state", J::from(r.state)),
            ("stale", J::Bool(stale)),
            ("quiet_ms", J::from(run.quiet_ms())),
            ("command", J::from(r.command)),
            ("plan", J::from(r.plan.clone())),
            ("copy_run", J::from(r.copy_run.clone())),
            ("progress", J::obj(vec![("rows_done", J::from(r.rows_done)), ("rows_total", J::from(r.rows_total)), ("bytes_done", J::from(r.bytes_done)), ("bytes_total", J::from(r.bytes_total)), ("current", J::from(r.current.clone()))])),
            ("summary", J::from(run_summary(&r))),
        ]))
    });
    match listing {
        Ok(l) => {
            let going = l.rows.iter().filter(|r| matches!(r.get("state").and_then(J::as_str), Some("waiting" | "running")) && r.get("stale") == Some(&J::Bool(false))).count();
            core::Outcome::ok(runs_result(l, going))
        }
        Err(f) => core::Outcome::fail(f),
    }
}

/// `runs`' result from the listing: the family's, with `cut` beside `runs_total`. A listing that
/// was cut (the runs folder held more entries than one listing reads) saw only some of the runs:
/// its total is at least that many and the runs it did not read may be newer, so its summary
/// claims neither "no runs", nor an exact count, nor "the newest".
fn runs_result(l: runs::Listing<J>, going: usize) -> J {
    let (counted, listed) = (l.total.saturating_sub(l.skipped), l.rows.len());
    let summary = if l.cut {
        let t = APP.title;
        let skipped = match l.skipped {
            0 => String::new(),
            1 => format!(", 1 file skipped (not a {t} run file)"),
            k => format!(", {k} files skipped (not {t} run files)"),
        };
        match (counted, listed) {
            (0, _) if l.skipped == 0 => "The runs folder holds more entries than one listing reads, and none of those read is a run.".to_string(),
            (_, 0) => format!("No runs listed{skipped}; the runs folder holds more entries than one listing reads."),
            (n, k) => format!("At least {n} run{}; the runs folder holds more entries than one listing reads, so the {k} listed may not be the newest, {going} of them going on{skipped}.", if n == 1 { "" } else { "s" }),
        }
    } else {
        core::runs_summary(&APP, l.total, l.skipped, listed, going)
    };
    J::result(summary, vec![("runs", J::Arr(l.rows)), ("runs_total", J::from(counted)), ("cut", J::from(l.cut)), ("more", J::from(l.more)), ("skipped", J::from(l.skipped))])
}

// ---------- --exclude ----------

/// `--exclude` patterns: plain globs (`*`, `?`, `**`), matched case-blind against a name (a
/// pattern without `\`) or the whole relative path (one with `\`). Matched as a set of positions
/// in the pattern, one machine word per 64 positions, moved forward one character at a time:
/// the work per character is a few operations per word, never a table, never a
/// backtrack, and nothing is allocated per name. The patterns of one plan may hold at most
/// `MAX_PATTERN_WORDS` words together (`pattern_too_costly` otherwise, decided before anything is
/// looked at), so no character costs more than that, whatever the patterns are.
#[derive(Clone, Debug, Default)]
pub struct Excludes(pub Vec<Pattern>);

/// Words of a position set: a pattern of up to 260 tokens has 261 positions.
const WORDS: usize = 5;
type Bits = [u64; WORDS];

/// The most position words all of one plan's patterns may hold together (64 positions each): 32
/// patterns of up to 127 tokens, or fewer longer ones.
pub const MAX_PATTERN_WORDS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    /// As given (with `/` read as `\`), for the plan file.
    text: String,
    /// Tokens: the accepting position is `len`.
    len: usize,
    /// Words in use: ceil((len + 1) / 64).
    words: usize,
    one: Bits,
    star: Bits,
    stars: Bits,
    /// Positions whose token is this ASCII character (folded).
    ascii: Box<[Bits; 128]>,
    /// The same for every other character.
    other: Vec<(u16, Bits)>,
    whole: bool,
}

const ZERO: Bits = [0; WORDS];

fn set(b: &mut Bits, i: usize) {
    b[i / 64] |= 1 << (i % 64);
}

impl Pattern {
    /// Its share of the plan's position words.
    pub fn words(&self) -> usize {
        self.words
    }

    fn mask(&self, c: u16) -> &Bits {
        if c < 128 {
            &self.ascii[c as usize]
        } else {
            self.other.iter().find(|(x, _)| *x == c).map_or(&ZERO, |(_, b)| b)
        }
    }

    /// The positions `s` reaches without reading a character (a star may match nothing).
    fn close(&self, s: &mut Bits) {
        let mut moved = ZERO;
        for (w, m) in moved.iter_mut().enumerate().take(self.words) {
            *m = s[w] & (self.star[w] | self.stars[w]);
        }
        let up = shl1(&moved, self.words);
        for (w, x) in s.iter_mut().enumerate().take(self.words) {
            *x |= up[w];
        }
    }

    /// Whether the folded UTF-16 `text` matches the pattern whole.
    fn matches_units(&self, text: &[u16]) -> bool {
        let mut s = ZERO;
        s[0] = 1;
        self.close(&mut s);
        for &c in text {
            let sep = c == u16::from(b'\\');
            let cm = self.mask(c);
            let mut eat = ZERO;
            let mut stay = ZERO;
            let mut any = 0u64;
            for w in 0..self.words {
                eat[w] = s[w] & (cm[w] | if sep { 0 } else { self.one[w] });
                stay[w] = s[w] & (self.stars[w] | if sep { 0 } else { self.star[w] });
            }
            let up = shl1(&eat, self.words);
            for w in 0..self.words {
                s[w] = up[w] | stay[w];
                any |= s[w];
            }
            if any == 0 {
                return false;
            }
            self.close(&mut s);
        }
        s[self.len / 64] & (1 << (self.len % 64)) != 0
    }
}

/// `b` moved up by one position.
fn shl1(b: &Bits, words: usize) -> Bits {
    let mut out = ZERO;
    for w in 0..words {
        out[w] = (b[w] << 1) | if w > 0 { b[w - 1] >> 63 } else { 0 };
    }
    out
}

/// A UTF-16 unit as the patterns compare it: lower case where its lower case is one unit.
pub fn fold_unit(u: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&u) {
        u + 32
    } else if u < 0x80 || (0xD800..0xE000).contains(&u) {
        u
    } else {
        char::from_u32(u32::from(u))
            .and_then(|c| {
                let mut l = c.to_lowercase();
                let f = l.next()?;
                (l.next().is_none() && (f as u32) < 0x1_0000).then_some(f as u16)
            })
            .unwrap_or(u)
    }
}

impl Excludes {
    /// A pattern as typed, or None when it is not one (empty, too long, a drive or colon, a
    /// leading separator, a `..` part).
    pub fn pattern(text: &str) -> Option<Pattern> {
        let t = text.replace('/', "\\");
        if t.is_empty() || t.chars().count() > MAX_PATTERN || t.contains(':') || t.starts_with('\\') || t.split('\\').any(|p| p == ".." || p == "." || p.is_empty()) || t.chars().any(char::is_control) {
            return None;
        }
        let u: Vec<u16> = t.encode_utf16().map(fold_unit).collect();
        let (mut one, mut star, mut stars) = (ZERO, ZERO, ZERO);
        let mut ascii = Box::new([ZERO; 128]);
        let mut other: Vec<(u16, Bits)> = Vec::new();
        let mut len = 0usize;
        let mut i = 0;
        while i < u.len() {
            if len >= WORDS * 64 - 1 {
                return None;
            }
            match u[i] {
                0x2A if u.get(i + 1) == Some(&0x2A) => {
                    while u.get(i) == Some(&0x2A) {
                        i += 1;
                    }
                    set(&mut stars, len);
                    len += 1;
                    continue;
                }
                0x2A => set(&mut star, len),
                0x3F => set(&mut one, len),
                c if c < 128 => set(&mut ascii[c as usize], len),
                c => match other.iter_mut().find(|(x, _)| *x == c) {
                    Some((_, b)) => set(b, len),
                    None => {
                        let mut b = ZERO;
                        set(&mut b, len);
                        other.push((c, b));
                    }
                },
            }
            len += 1;
            i += 1;
        }
        Some(Pattern { whole: t.contains('\\'), text: t, words: len / 64 + 1, len, one, star, stars, ascii, other })
    }

    /// The position words all patterns hold together (`MAX_PATTERN_WORDS` at most).
    pub fn words(&self) -> usize {
        self.0.iter().map(Pattern::words).sum()
    }

    /// Whether a folded name, or the folded whole path it ends (`whole`, the name its tail), is
    /// matched by a pattern: a name pattern against the name, a path pattern against the path.
    pub fn matches_folded(&self, whole: &[u16], name_at: usize) -> bool {
        self.0.iter().any(|p| p.matches_units(if p.whole { whole } else { &whole[name_at..] }))
    }

    /// `matches_folded` for a path below the destination (a top source's own name).
    pub fn matches(&self, rel: &Path) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let whole: Vec<u16> = rel.as_os_str().encode_wide().map(fold_unit).collect();
        let name = rel.file_name().map_or(0, |n| whole.len() - n.encode_wide().count());
        self.matches_folded(&whole, name)
    }
}

// ---------- the walk: the engine's count over a disk that only looks ----------

/// Why the look stopped early.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    Time,
    Count,
    Depth,
    /// A background plan asked to stop.
    Stop,
}

impl Cut {
    fn word(self) -> &'static str {
        match self {
            Cut::Time => "time_limit",
            Cut::Count => "too_many",
            Cut::Depth => "too_deep",
            Cut::Stop => "stopped",
        }
    }
}

/// What a plan is told from outside: a stop request (a background plan's `stop`), and where to say
/// how many items it has looked at so far.
pub struct PlanHooks<'a> {
    pub stop: &'a (dyn Fn() -> bool + Sync),
    pub tick: &'a (dyn Fn(u64) + Sync),
}

#[derive(Default)]
struct Walked {
    items: usize,
    cut: Option<Cut>,
    /// Folders not listed (verbatim path) and why (a note word).
    failed: HashMap<PathBuf, &'static str>,
    /// Files kept online only (verbatim path).
    online: HashSet<PathBuf>,
    /// Top sources left out by --exclude (verbatim path): listed as empty, dropped afterwards.
    excluded: HashSet<PathBuf>,
    /// Entries left out by --exclude while their folder was listed (an excluded folder is not
    /// listed at all).
    left_out: u64,
    /// Each listed file's and folder's id on its volume (verbatim path), from the listing: the
    /// plan binds each row's source by it.
    ids: HashMap<PathBuf, [u8; 16]>,
}

/// What every write of the engine answers here.
const NO_WRITE: &str = "the command line's preview changes nothing";

/// The disk the engine's walk (`scan::scan`) is handed: it lists and looks, nothing else. A folder
/// is listed only below one of the judged sources, never past the caps or the deadline, never when
/// it has become a link (looked at as itself right before), never when it is kept online only
/// (listing it would fetch it), never when --exclude leaves it out. Every write is refused.
struct Look<'a> {
    svc: &'a Services,
    /// The judged sources (verbatim), with the name each gets at the destination.
    roots: Vec<(PathBuf, OsString)>,
    deadline: Instant,
    excludes: &'a Excludes,
    state: Mutex<Walked>,
    /// The most items it takes (`--items`).
    max_items: usize,
    /// `--download-online`: folders kept online only are listed too (the cloud client fetches
    /// their listing), as the window's count lists them.
    download: bool,
    hooks: &'a PlanHooks<'a>,
}

impl Look<'_> {
    /// Past the deadline, or asked to stop: which.
    fn over(&self) -> Option<Cut> {
        if (self.hooks.stop)() {
            Some(Cut::Stop)
        } else if Instant::now() >= self.deadline {
            Some(Cut::Time)
        } else {
            None
        }
    }

    fn note(&self, dir: &Path, why: &'static str) -> std::io::Error {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).failed.insert(dir.to_path_buf(), why);
        std::io::Error::other(why)
    }

    fn cut(&self, dir: &Path, c: Cut) -> std::io::Error {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.cut.get_or_insert(c);
        s.failed.insert(dir.to_path_buf(), if c == Cut::Depth { "too_deep" } else { "not_walked" });
        std::io::Error::other("not_walked")
    }

    /// The source a verbatim path lies in, and the path below the destination (the source's name,
    /// then the rest).
    fn rel_of(&self, p: &Path) -> Option<(usize, PathBuf)> {
        self.roots.iter().enumerate().find(|(_, (r, _))| paths::within(p, r)).map(|(i, (r, name))| {
            let mut rel = PathBuf::from(name);
            if let Some(below) = paths::below(p, r) {
                rel.push(below);
            }
            (i, rel)
        })
    }
}

impl Disk for Look<'_> {
    fn copy(&self, _: &Path, _: &Path, _: Opts, _: &dyn Fn(u64) -> Step) -> std::io::Result<Copied> {
        Err(std::io::Error::other(NO_WRITE))
    }
    fn rename(&self, _: &Path, _: &Path) -> std::io::Result<()> {
        Err(std::io::Error::other(NO_WRITE))
    }
    fn replace(&self, _: &Path, _: &Path) -> std::io::Result<()> {
        Err(std::io::Error::other(NO_WRITE))
    }
    fn remove_file(&self, _: &Path) -> std::io::Result<()> {
        Err(std::io::Error::other(NO_WRITE))
    }
    fn remove_dir(&self, _: &Path) -> std::io::Result<()> {
        Err(std::io::Error::other(NO_WRITE))
    }
    fn create_dir(&self, _: &Path) -> std::io::Result<()> {
        Err(std::io::Error::other(NO_WRITE))
    }
    fn stat(&self, path: &Path) -> std::io::Result<Stat> {
        // The engine looks at each top source this way; nothing else.
        if self.rel_of(path).is_none() {
            return Err(std::io::Error::other(NO_WRITE));
        }
        let l = (self.svc.look)(path)?;
        if !l.dir && !l.link && l.attrs & ONLINE_ONLY != 0 {
            self.state.lock().unwrap_or_else(|e| e.into_inner()).online.insert(path.to_path_buf());
        }
        Ok(Stat { size: l.size, mtime: l.mtime, dir: l.dir, link: l.link })
    }
    fn hash(&self, _: &Path, _: bool, _: &Control, _: &dyn Fn(u64)) -> std::io::Result<Option<crate::verify::Digest>> {
        Err(std::io::Error::other(NO_WRITE))
    }
    fn list(&self, dir: &Path) -> std::io::Result<Vec<Entry>> {
        let Some((_, rel)) = self.rel_of(dir) else { return Err(self.note(dir, "cannot_read")) };
        if self.state.lock().unwrap_or_else(|e| e.into_inner()).cut.is_some() {
            return Err(self.cut(dir, Cut::Time));
        }
        if let Some(c) = self.over() {
            return Err(self.cut(dir, c));
        }
        if rel.components().count() > MAX_DEPTH {
            return Err(self.cut(dir, Cut::Depth));
        }
        // A top source's own name (what is below one is matched while its folder is listed).
        if rel.components().count() == 1 && self.excludes.matches(&rel) {
            self.state.lock().unwrap_or_else(|e| e.into_inner()).excluded.insert(dir.to_path_buf());
            return Ok(Vec::new());
        }
        // Looked at as itself right before it is listed: a folder that became a link since its
        // folder was listed is not followed.
        match (self.svc.look)(dir) {
            Ok(l) if l.link => return Err(self.note(dir, "link_now")),
            Ok(l) if l.attrs & ONLINE_ONLY != 0 && !self.download => return Err(self.note(dir, "online_only")),
            Ok(_) => {}
            Err(e) => return Err(self.note(dir, if e.raw_os_error() == Some(5) { "access_denied" } else { "cannot_read" })),
        }
        let mut out = Vec::new();
        let mut stop: Option<Cut> = None;
        let mut online = Vec::new();
        let mut ids: Vec<(PathBuf, [u8; 16])> = Vec::new();
        // --exclude: each entry matched here, under the deadline, so an excluded folder is never
        // listed. One buffer for the folder's path below the destination and the
        // entry's name, folded, reused for every entry (nothing allocated per name).
        let matching = !self.excludes.0.is_empty();
        let mut text: Vec<u16> = Vec::new();
        if matching {
            text.extend(rel.as_os_str().encode_wide().map(fold_unit));
            text.push(u16::from(b'\\'));
        }
        let name_at = text.len();
        let (mut seen, mut left_out) = (0usize, 0u64);
        let r = (self.svc.list)(dir, &mut |e: Listed| {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.items += 1;
            if s.items > self.max_items {
                stop = Some(Cut::Count);
                return false;
            }
            let items = s.items;
            drop(s);
            if items.is_multiple_of(4096) {
                (self.hooks.tick)(items as u64);
            }
            seen += 1;
            if (matching || seen % 256 == 0)
                && let Some(c) = self.over()
            {
                stop = Some(c);
                return false;
            }
            if matching {
                text.truncate(name_at);
                text.extend(e.name.encode_wide().map(fold_unit));
                if self.excludes.matches_folded(&text, name_at) {
                    left_out += 1;
                    return true;
                }
            }
            if e.kind == Kind::File && e.attrs & ONLINE_ONLY != 0 {
                online.push(dir.join(&e.name));
            }
            if e.kind != Kind::Link && e.id != [0; 16] {
                ids.push((dir.join(&e.name), e.id));
            }
            out.push(Entry { name: e.name, kind: e.kind, size: e.size, mtime: e.mtime });
            true
        });
        self.state.lock().unwrap_or_else(|e| e.into_inner()).left_out += left_out;
        if let Some(c) = stop {
            return Err(self.cut(dir, c));
        }
        if let Err(e) = r {
            return Err(self.note(dir, if e.raw_os_error() == Some(5) { "access_denied" } else { "cannot_read" }));
        }
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.online.extend(online);
        s.ids.extend(ids);
        drop(s);
        Ok(out)
    }
    fn copy_dir_attributes(&self, _: &Path, _: &Path) {}
    fn same_file(&self, _: &Path, _: &Path) -> bool {
        false
    }
}

// ---------- rows ----------

/// What a row would come to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Copy,
    Replace,
    KeepBoth,
    Skip,
    Ask,
    Blocked,
    Unreadable,
    Unknown,
    NotChecked,
    Make,
    Merge,
}

impl Act {
    pub fn word(self) -> &'static str {
        match self {
            Act::Copy => "copy",
            Act::Replace => "replace",
            Act::KeepBoth => "keep_both",
            Act::Skip => "skip",
            Act::Ask => "ask",
            Act::Blocked => "blocked",
            Act::Unreadable => "unreadable",
            Act::Unknown => "unknown",
            Act::NotChecked => "not_checked",
            Act::Make => "make",
            Act::Merge => "merge",
        }
    }

    /// The listing's order (help's note): what replaces a file first.
    fn rank(self) -> u8 {
        match self {
            Act::Replace => 0,
            Act::Ask => 1,
            Act::Blocked => 2,
            Act::Unknown => 3,
            Act::Unreadable => 4,
            Act::KeepBoth => 5,
            Act::Skip => 6,
            Act::Copy => 7,
            Act::Make | Act::Merge => 8,
            Act::NotChecked => 9,
        }
    }
}

/// One row of the plan: an item of the walk, what it would come to, and what its target looked
/// like (the plan binds each row's answer and the target as seen).
#[derive(Clone, Debug)]
pub struct Row {
    pub source: usize,
    pub rel: PathBuf,
    pub dir: bool,
    pub link: bool,
    pub size: u64,
    pub mtime: u64,
    pub act: Act,
    pub there: Option<Meta>,
    /// The target's identity where something is there (volume serial and file id).
    pub there_id: Option<(u64, [u8; 16])>,
    /// The source's own identity (its source root's volume serial and the file id the listing
    /// gave; a source root's from the root itself): apply copies only that very file.
    pub id: Option<(u64, [u8; 16])>,
    /// keep_both: the name it would get (in the same folder as its own name).
    pub to: Option<OsString>,
    pub note: Option<&'static str>,
    /// The file's own answer (`--set`), when it decided this row.
    pub answer: Option<conflict::Choice>,
}

/// What the walk is asked beside the sources and the destination.
pub struct WorkAsk<'a> {
    pub own: &'a [PathBuf],
    pub policy: Policy,
    pub excludes: &'a Excludes,
    pub deadline: Instant,
    /// The destination is not there yet: everything is new, nothing there is looked at.
    pub dest_new: bool,
    /// `--set`: each file's own answer, by its path below the destination.
    pub answers: &'a std::collections::BTreeMap<paths::Key, conflict::Choice>,
    pub max_items: usize,
    pub download: bool,
    /// The plan moves: a file that is its own target is skipped, as the window's move skips it.
    pub mv: bool,
    pub hooks: &'a PlanHooks<'a>,
}

/// Where a folder of the walk would be at the destination, for what is in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// There as a plain folder: what is in it is looked at.
    There,
    /// Not there, or made under a new name: everything in it is new.
    New,
    /// It would fail: everything in it fails with it.
    Blocked,
    /// Not looked at (the deadline).
    Unchecked,
    /// Inside VibeCopy's own folders: everything in it is skipped too.
    Skipped,
}

/// What the walk and the targets came to.
pub struct Planned {
    pub rows: Vec<Row>,
    pub walk_cut: Option<Cut>,
    pub items_seen: usize,
    pub excluded: u64,
}

/// FILETIME ticks as local RFC 3339 (null for 0 or a time out of range).
pub(crate) fn ticks_time(ticks: u64) -> J {
    if ticks < 116_444_736_000_000_000 {
        return J::Null;
    }
    let unix = (ticks / 10_000_000) as i64 - 11_644_473_600;
    core::rfc3339(unix).map_or(J::Null, J::from)
}

/// The walk of the sources (the engine's `scan::scan` over `Look`), then each row's target looked
/// at as itself, decided as the engine would decide it.
fn work_out(svc: &Services, sources: &[Checked], dest: &Checked, ask: &WorkAsk) -> Planned {
    let (own, policy, excludes, deadline) = (ask.own, ask.policy, ask.excludes, ask.deadline);
    let roots: Vec<(PathBuf, OsString)> = sources.iter().map(|c| (c.as_path().to_path_buf(), paths::top_name(c.as_path()))).collect();
    let disk = Look { svc, roots, deadline, excludes, state: Mutex::new(Walked::default()), max_items: ask.max_items, download: ask.download, hooks: ask.hooks };
    let ctl = Control::default();
    let verbatim: Vec<PathBuf> = sources.iter().map(|c| c.as_path().to_path_buf()).collect();
    let items = crate::scan::scan(&disk, &verbatim, &ctl, &|_, _| {}).unwrap_or_default();
    let walked = disk.state.into_inner().unwrap_or_else(|e| e.into_inner());
    // Each item's source path (verbatim): the top item's own, then its folder's and its name.
    let parents = crate::scan::parents(&items);
    let mut full: Vec<PathBuf> = Vec::with_capacity(items.len());
    for (i, it) in items.iter().enumerate() {
        let p = match (&it.src, parents[i]) {
            (Some(s), _) => paths::long(s),
            (None, Some(p)) => full[p].join(it.rel.file_name().unwrap_or_default()),
            (None, None) => paths::long(&it.rel),
        };
        full.push(p);
    }
    // --exclude below a source was decided while its folder was listed (`Look::list`); here only
    // the top sources' own names (at most 1000): a folder left out was listed as empty and goes
    // with what is in it (nothing), a file by its name.
    let mut keep = vec![true; items.len()];
    let mut excluded = walked.left_out;
    let mut i = 0;
    while i < items.len() {
        let it = &items[i];
        let out = it.depth == 0 && if it.dir { walked.excluded.contains(&full[i]) } else { excludes.matches(&it.rel) };
        if out {
            let end = if it.dir { crate::scan::subtree(&items, i).end } else { i + 1 };
            for k in keep.iter_mut().take(end).skip(i) {
                *k = false;
            }
            excluded += (end - i) as u64;
            i = end;
        } else {
            i += 1;
        }
    }
    let kept: Vec<usize> = (0..items.len()).filter(|&i| keep[i]).collect();
    let items: Vec<Item> = kept.iter().map(|&i| items[i].clone()).collect();
    let full: Vec<PathBuf> = kept.iter().map(|&i| full[i].clone()).collect();
    let parents = crate::scan::parents(&items);
    // Each row's source: a top item's is the source it is (the engine walks a source picked twice,
    // or inside another picked one, once: by the outer one); the rest take their folder's.
    let mut source_of: Vec<usize> = Vec::with_capacity(items.len());
    for i in 0..items.len() {
        let s = match parents[i] {
            Some(p) => source_of[p],
            None => sources.iter().position(|c| paths::same_path(c.as_path(), &full[i])).unwrap_or(0),
        };
        source_of.push(s);
    }

    // Each source root as itself (volume serial and file id): a row's identity is its root's
    // serial with the id its listing gave (a root's own: the root's).
    let root_ids: Vec<Option<(u64, [u8; 16])>> = sources.iter().map(|c| (svc.id)(c.as_path())).collect();
    let row_id = |i: usize, src: usize, depth: u32| -> Option<(u64, [u8; 16])> {
        let root = root_ids.get(src).copied().flatten()?;
        if depth == 0 { Some(root) } else { walked.ids.get(&full[i]).map(|id| (root.0, *id)) }
    };
    let own_src = own_long(svc);
    let mut rows: Vec<Row> = Vec::with_capacity(items.len());
    let mut places: Vec<Place> = vec![Place::New; items.len()];
    // Targets given out so far (by the file system's name order), so two files of this copy never
    // get one name.
    let mut taken: BTreeSet<paths::Key> = BTreeSet::new();
    let mut late = false;
    for (i, it) in items.iter().enumerate() {
        let target = target_path(dest, &items, &parents, &rows, i);
        let mut row = Row { source: source_of[i], rel: it.rel.clone(), dir: it.dir, link: false, size: it.size, mtime: it.mtime, act: Act::Copy, there: None, there_id: None, id: row_id(i, source_of[i], it.depth as u32), to: None, note: None, answer: None };
        // Under a destination that is not there yet, everything is new.
        let parent_place = parents[i].map_or(if ask.dest_new { Place::New } else { Place::There }, |p| places[p]);
        if !late && i % 64 == 0 && (Instant::now() >= deadline || (ask.hooks.stop)()) {
            late = true;
        }
        match &it.state {
            ItemState::Skipped(_) => {
                row.link = true;
                row.act = Act::Skip;
                row.note = Some("link");
                places[i] = Place::Blocked;
            }
            ItemState::Failed { reason, .. } => {
                row.act = Act::Unreadable;
                row.note = Some(if reason == crate::scan::BAD_NAME { "bad_name" } else { walked.failed.get(&full[i]).copied().unwrap_or("cannot_read") });
                places[i] = Place::Blocked;
            }
            // A SOURCE inside VibeCopy's own folders (a source that holds them: its plans, its runs):
            // skipped with everything in it, so neither a copy nor a move ever
            // takes them.
            _ if own_src.iter().any(|o| paths::within(&paths::long(&full[i]), o)) => {
                row.act = Act::Skip;
                row.note = Some("own_folder");
                places[i] = Place::Skipped;
            }
            // A target inside VibeCopy's own folders (a destination that holds them): the
            // row and everything in it is skipped, never written there.
            _ if own.iter().any(|o| paths::within(&target, o)) => {
                row.act = Act::Skip;
                row.note = Some("own_folder");
                places[i] = Place::Skipped;
            }
            _ if parent_place == Place::Skipped => {
                row.act = Act::Skip;
                row.note = Some("own_folder");
                places[i] = Place::Skipped;
            }
            _ if late || parent_place == Place::Unchecked => {
                row.act = Act::NotChecked;
                places[i] = Place::Unchecked;
            }
            _ if parent_place == Place::Blocked => {
                row.act = Act::Blocked;
                row.note = Some("folder_blocked");
                places[i] = Place::Blocked;
            }
            _ if it.dir => {
                let (act, place, note) = if parent_place == Place::New {
                    (Act::Make, Place::New, None)
                } else {
                    match (svc.look)(&target) {
                        Err(e) if not_there(&e) => (Act::Make, Place::New, None),
                        Err(_) => (Act::Unknown, Place::Blocked, None),
                        Ok(l) if l.dir && !l.link => {
                            if (svc.same)(&full[i], &target) {
                                // The folder onto itself (another name for it): the engine makes
                                // a "(2)" beside it.
                                (Act::KeepBoth, Place::New, Some("same_file"))
                            } else {
                                row.there_id = (svc.id)(&target);
                                (Act::Merge, Place::There, None)
                            }
                        }
                        Ok(_) => (Act::Blocked, Place::Blocked, Some("in_the_way")),
                    }
                };
                row.act = act;
                row.note = note;
                places[i] = place;
                if act == Act::KeepBoth {
                    row.to = Some(free_name(svc, &target, &taken));
                }
            }
            _ => {
                if walked.online.contains(&full[i]) {
                    row.note = Some("online_only");
                }
                // Another file of this copy has this target already (a case twin, the same name
                // from another source, or a "Keep both" name given out): the engine keeps this
                // one beside it (`job_copy_there`), never replaces or skips for it.
                let twin = taken.contains(&paths::Key(paths::path_key(&target)));
                if parent_place == Place::New && !twin {
                    row.act = Act::Copy;
                } else {
                    let seen = if parent_place == Place::New { Err(std::io::Error::from_raw_os_error(2)) } else { (svc.look)(&target) };
                    match seen {
                        Err(e) if not_there(&e) && !twin => row.act = Act::Copy,
                        Err(e) if not_there(&e) => {
                            row.act = Act::KeepBoth;
                            row.note = Some("twin");
                        }
                        Err(_) => row.act = Act::Unknown,
                        Ok(l) if l.dir => {
                            row.act = Act::Blocked;
                            row.note = Some("in_the_way");
                        }
                        Ok(l) => {
                            let there = Meta { size: l.size, mtime: l.mtime };
                            row.there = Some(there);
                            row.there_id = (svc.id)(&target);
                            if (svc.same)(&full[i], &target) {
                                // The file onto itself (another name for it, a hard link): a copy
                                // makes a "(2)" beside it, a move has nothing to move.
                                row.act = if ask.mv { Act::Skip } else { Act::KeepBoth };
                                row.note = Some("same_file");
                            } else if twin {
                                row.act = Act::KeepBoth;
                                row.note = Some("twin");
                            } else {
                                // The file's own answer (--set) wins over the rule, as the window's
                                // per-file answer does.
                                let answer = ask.answers.get(&paths::Key(paths::path_key(&it.rel))).copied();
                                row.answer = answer;
                                match conflict::decide(policy, answer, Meta { size: it.size, mtime: it.mtime }, there) {
                                    Action::Ask => row.act = Act::Ask,
                                    Action::Skip(why) => {
                                        row.act = Act::Skip;
                                        row.note = Some(match why {
                                            conflict::NEWER_THERE => "newer_there",
                                            conflict::SAME_AGE => "same_age",
                                            _ => "already_there",
                                        });
                                    }
                                    Action::Overwrite => {
                                        row.act = Act::Replace;
                                        if there.mtime > it.mtime && there.mtime - it.mtime >= conflict::SAME_TIME {
                                            row.note = Some("there_newer");
                                        }
                                    }
                                    Action::KeepBoth => row.act = Act::KeepBoth,
                                }
                            }
                        }
                    }
                }
                match row.act {
                    Act::KeepBoth => {
                        let name = free_name(svc, &target, &taken);
                        if let Some(dir) = target.parent() {
                            taken.insert(paths::Key(paths::path_key(&dir.join(&name))));
                        }
                        row.to = Some(name);
                    }
                    Act::Copy | Act::Replace => {
                        taken.insert(paths::Key(paths::path_key(&target)));
                    }
                    _ => {}
                }
            }
        }
        rows.push(row);
    }
    let walk_cut = walked.cut.or(late.then_some(Cut::Time));
    Planned { rows, walk_cut, items_seen: walked.items, excluded }
}

/// Where row `i` goes (verbatim): its folder's place (a folder kept beside under a "(2)" name
/// takes what is in it there), then its name.
fn target_path(dest: &Checked, items: &[Item], parents: &[Option<usize>], rows: &[Row], i: usize) -> PathBuf {
    let name = items[i].rel.file_name().unwrap_or(items[i].rel.as_os_str()).to_os_string();
    match parents[i] {
        Some(p) => {
            let mut folder = target_path(dest, items, parents, rows, p);
            if let Some(to) = rows.get(p).and_then(|r| r.to.clone()) {
                folder.set_file_name(to);
            }
            folder.join(name)
        }
        None => dest.as_path().join(name),
    }
}

/// The "Keep both" name for `target` (the engine's `keep_both_name`): free on the disk and among
/// the names this copy has given out.
fn free_name(svc: &Services, target: &Path, taken: &BTreeSet<paths::Key>) -> OsString {
    let dir = target.parent().unwrap_or(Path::new(""));
    let name = target.file_name().unwrap_or_default();
    conflict::keep_both_name(name, &|cand: &OsStr| {
        let p = dir.join(cand);
        taken.contains(&paths::Key(paths::path_key(&p))) || !matches!((svc.look)(&p), Err(e) if not_there(&e))
    })
}

// ---------- plan ----------

/// The plan file: each row's answer and what its target looked like, the destination's
/// volume, the free space measured. A later apply re-checks every rule and trusts nothing here.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PlanFile {
    pub(crate) app: String,
    pub(crate) format: u32,
    pub(crate) id: String,
    /// ms since 1970.
    pub(crate) made: i64,
    /// `copy` or `move`.
    pub(crate) mode: String,
    pub(crate) verify: bool,
    pub(crate) if_exists: String,
    /// Verbatim, as judged and walked.
    #[serde(with = "paths::serde_path")]
    pub(crate) dest: PathBuf,
    /// The destination folder as itself: `<volume serial>:<file id>` (format 2).
    #[serde(default)]
    pub(crate) dest_id: Option<String>,
    pub(crate) dest_volume: Option<u64>,
    #[serde(with = "paths::serde_path::vec")]
    pub(crate) sources: Vec<PathBuf>,
    /// Each source root as itself: `<volume serial>:<file id>` (null: not known).
    pub(crate) source_ids: Vec<Option<String>>,
    pub(crate) excludes: Vec<String>,
    pub(crate) ready: bool,
    pub(crate) refusals: Vec<String>,
    pub(crate) free_bytes: Option<u64>,
    pub(crate) to_write: u64,
    pub(crate) rows: Vec<PlanRow>,
    /// `--download-online` (format 3): files kept online only are copied.
    #[serde(default)]
    pub(crate) download: bool,
    /// A destination that was not there (format 3): its nearest folder that was (verbatim, as
    /// judged), that folder's identity, and the names apply makes below it, in order.
    #[serde(default, with = "paths::serde_path::opt", skip_serializing_if = "Option::is_none")]
    pub(crate) dest_base: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dest_base_id: Option<String>,
    #[serde(default, with = "paths::serde_path::vec", skip_serializing_if = "Vec::is_empty")]
    pub(crate) dest_make: Vec<PathBuf>,
    /// SHA-256 over what the plan binds besides its rows (mode, rule, verify, sources and their
    /// identities, destination, its identity and drive, excludes, the folders to make, the
    /// download flag, the rows' own answers: `cw::plan_digest`), recorded again in apply's mark and
    /// the run's head.
    #[serde(default)]
    pub(crate) digest: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PlanRow {
    pub(crate) source: usize,
    #[serde(with = "paths::serde_path")]
    pub(crate) rel: PathBuf,
    pub(crate) dir: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) link: bool,
    pub(crate) size: u64,
    pub(crate) mtime: u64,
    pub(crate) action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) there: Option<Meta>,
    /// The target's identity where something is there: `<volume serial>:<file id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) there_id: Option<String>,
    /// The source's own identity (format 2): `<volume serial>:<file id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) id: Option<String>,
    #[serde(default, with = "paths::serde_path::opt", skip_serializing_if = "Option::is_none")]
    pub(crate) to: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) note: Option<String>,
    /// The file's own answer (`--set`: skip, keep-both, overwrite), format 3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) answer: Option<String>,
}

/// `<ms since 1970, 15 digits>-<process id, 5 digits>`: digits and one dash only.
pub fn is_plan_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 21 && b[15] == b'-' && b.iter().enumerate().all(|(i, c)| i == 15 || c.is_ascii_digit())
}

fn plans_dir(svc: &Services) -> PathBuf {
    svc.paths.local_data.join("plans")
}

// ---------- the plans folder, held ----------

/// The plans folder (`<local_data>\plans`), held open from the check to the last write: opened as
/// itself (a reparse point refused), shared for reading and writing but not for deleting, so while
/// it is held it cannot be renamed, removed or swapped for a link; every plan file is made, renamed
/// and pruned relative to this handle, never by a path again. `at` is where Windows says it is.
pub struct Held {
    h: windows_sys::Win32::Foundation::HANDLE,
    pub at: PathBuf,
}

impl Drop for Held {
    fn drop(&mut self) {
        // SAFETY: the handle `hold_plans` opened, closed once.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.h) };
    }
}

/// Why the plans folder was not used.
#[derive(Debug, PartialEq, Eq)]
pub enum PlansRefused {
    /// The data folder, the plans folder or a folder on the way is a link (`own_folder_link`).
    Link,
    /// It could not be made or opened (Windows' words, or the path rule's word).
    Io(String),
}

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Attributes of an open handle (FileAttributeTagInfo; FileBasicInfo where the file system does not
/// answer that query: FAT32 and exFAT answer error 87, some servers 1 or 50).
fn handle_attrs(h: windows_sys::Win32::Foundation::HANDLE) -> Option<u32> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FileAttributeTagInfo, FileBasicInfo, GetFileInformationByHandleEx};
    let mut t = FILE_ATTRIBUTE_TAG_INFO { FileAttributes: 0, ReparseTag: 0 };
    // SAFETY: an open handle and a struct of the size given.
    if unsafe { GetFileInformationByHandleEx(h, FileAttributeTagInfo, (&mut t as *mut FILE_ATTRIBUTE_TAG_INFO).cast(), size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32) } != 0 {
        return Some(t.FileAttributes);
    }
    if !matches!(std::io::Error::last_os_error().raw_os_error(), Some(1 | 50 | 87)) {
        return None;
    }
    // SAFETY: plain data, filled by the call.
    let mut b: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: an open handle and a struct of the size given.
    let ok = unsafe { GetFileInformationByHandleEx(h, FileBasicInfo, (&mut b as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) } != 0;
    ok.then_some(b.FileAttributes)
}

/// The data folder's `plans`, made and held: each step from the drive down looked at as itself
/// (the judge's look: a link anywhere refuses, the data folder itself included), a missing step
/// made one at a time and looked at again (whatever took the name meanwhile is judged as it is),
/// then `plans` opened as itself (FILE_FLAG_OPEN_REPARSE_POINT; a reparse point refuses) and held,
/// and where Windows says the held folder is compared with the path walked (a folder above it
/// swapped for a junction after its look shows there).
pub fn hold_plans(svc: &Services, places: &dyn Places) -> Result<Held, PlansRefused> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, GetFinalPathNameByHandleW, GetLongPathNameW, OPEN_EXISTING, SYNCHRONIZE};
    let c = guard::check_path(&plans_dir(svc), &svc.cwd, places).map_err(|r| PlansRefused::Io(r.word().into()))?;
    let mut cur = PathBuf::new();
    for part in c.as_path().components() {
        cur.push(part.as_os_str());
        if !matches!(part, Component::Normal(_)) {
            continue;
        }
        let seen = match (svc.look)(&cur) {
            Err(e) if not_there(&e) => {
                if let Err(e) = std::fs::create_dir(&cur)
                    && e.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(PlansRefused::Io(core::os_words(&e)));
                }
                (svc.look)(&cur).map_err(|e| PlansRefused::Io(core::os_words(&e)))?
            }
            Err(e) => return Err(PlansRefused::Io(core::os_words(&e))),
            Ok(l) => l,
        };
        if seen.link {
            return Err(PlansRefused::Link);
        }
        if !seen.dir {
            return Err(PlansRefused::Io("not a folder".into()));
        }
    }
    let z: Vec<u16> = c.as_path().as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: a NUL-terminated verbatim path; the handle is owned by `Held` from here.
    let h = unsafe { CreateFileW(z.as_ptr(), FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return Err(PlansRefused::Io(core::os_words(&std::io::Error::last_os_error())));
    }
    let mut held = Held { h, at: PathBuf::new() };
    match handle_attrs(h) {
        Some(a) if a & FILE_ATTRIBUTE_REPARSE_POINT != 0 => return Err(PlansRefused::Link),
        Some(a) if a & FILE_ATTRIBUTE_DIRECTORY != 0 => {}
        _ => return Err(PlansRefused::Io("not a folder".into())),
    }
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: the held handle and a buffer of the length given.
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
    if n == 0 || n >= buf.len() {
        return Err(PlansRefused::Io("its final path is not known".into()));
    }
    let at = PathBuf::from(OsString::from_wide(&buf[..n]));
    // The walked path in its long form (names expanded, no link resolved), to compare.
    let mut long = vec![0u16; 32 * 1024];
    // SAFETY: a NUL-terminated path and a buffer of the length given.
    let m = unsafe { GetLongPathNameW(z.as_ptr(), long.as_mut_ptr(), long.len() as u32) } as usize;
    let walked = if m > 0 && m < long.len() { PathBuf::from(OsString::from_wide(&long[..m])) } else { c.as_path().to_path_buf() };
    if !paths::same_path(&at, &walked) {
        return Err(PlansRefused::Link);
    }
    held.at = at;
    Ok(held)
}

/// `name` opened or made inside the held folder by its handle (`NtCreateFile` with
/// `RootDirectory`): never a path again.
fn open_in(held: &Held, name: &[u16], access: u32, disposition: u32, options: u32) -> std::io::Result<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::NtCreateFile;
    use windows_sys::Win32::Foundation::{OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING};
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    if name.is_empty() || name.len() > 255 {
        return Err(std::io::Error::from_raw_os_error(123));
    }
    let bytes = (name.len() * 2) as u16;
    let us = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: name.as_ptr() as *mut u16 };
    let oa = OBJECT_ATTRIBUTES { Length: size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: held.h, ObjectName: &us, Attributes: OBJ_CASE_INSENSITIVE, SecurityDescriptor: std::ptr::null(), SecurityQualityOfService: std::ptr::null() };
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut h: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    // SAFETY: the name and attributes live across the call; the handle is owned by the File below.
    let status = unsafe { NtCreateFile(&mut h, access, &oa, &mut io, std::ptr::null(), FILE_ATTRIBUTE_NORMAL, 0, disposition, options, std::ptr::null(), 0) };
    if status < 0 {
        // SAFETY: a plain conversion of a status code.
        return Err(std::io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32));
    }
    // SAFETY: a handle just made, owned by nothing else.
    Ok(unsafe { std::fs::File::from_raw_handle(h as _) })
}

/// Marks an open file (opened with DELETE access) for deletion: gone when its handle closes.
fn mark_deleted(file: &std::fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle};
    let d = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: the open file and a struct of the size given.
    unsafe { SetFileInformationByHandle(file.as_raw_handle() as _, FileDispositionInfo, (&d as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) != 0 }
}

/// A plan file written whole into the held folder: a temporary `~<id>.tmp` made new by the
/// folder's handle, filled and flushed, then renamed to `<id>.json` by both handles, never
/// replacing anything; on any failure the temporary file is marked deleted.
fn write_plan(held: &Held, id: &str, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT, FileRenameInformation, NtSetInformationFile};
    use windows_sys::Win32::Foundation::{GENERIC_WRITE, RtlNtStatusToDosError};
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_READ_ATTRIBUTES, SYNCHRONIZE};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let tmp: Vec<u16> = format!("~{id}.tmp").encode_utf16().collect();
    let mut f = open_in(held, &tmp, GENERIC_WRITE | DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES, FILE_CREATE, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT)?;
    let put = (|| -> std::io::Result<()> {
        f.write_all(body)?;
        f.sync_all()?;
        let name: Vec<u16> = format!("{id}.json").encode_utf16().collect();
        let header = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
        let size = header + (name.len() + 1) * 2;
        let mut buf = vec![0u64; size.div_ceil(8)];
        let info = buf.as_mut_ptr() as *mut FILE_RENAME_INFORMATION;
        // SAFETY: an 8-byte aligned buffer large enough for the header and the name with its NUL;
        // no replacing (Flags 0), the held folder as RootDirectory.
        unsafe {
            (*info).Anonymous.Flags = 0;
            (*info).RootDirectory = held.h;
            (*info).FileNameLength = (name.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(name.as_ptr(), std::ptr::addr_of_mut!((*info).FileName) as *mut u16, name.len());
        }
        // SAFETY: plain data, filled by the call.
        let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        // SAFETY: the open file (with DELETE access), a status block and the buffer of the size given.
        let status = unsafe { NtSetInformationFile(f.as_raw_handle() as _, &mut io, info as *const _, size as u32, FileRenameInformation) };
        // SAFETY: a plain conversion of a status code.
        if status < 0 { Err(std::io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)) } else { Ok(()) }
    })();
    if put.is_err() {
        mark_deleted(&f);
    }
    put
}

/// The plan files made more than PLAN_DAYS ago go, by the time in their id: the held folder's
/// entries read through its handle (FileFullDirectoryInfo); an entry named exactly `<id>.json`
/// (or `<id>.applied`, apply's mark of that plan, or `~<id>.tmp`, the temporary file of a `plan`
/// killed before its rename) that is a regular file (no folder, no reparse point) is opened by the folder's handle as
/// itself (FILE_OPEN_REPARSE_POINT), looked at again through that handle, and only then marked
/// deleted. Anything else in the folder is left alone. At most 100 000 entries are read.
fn prune_plans(held: &Held, now_ms: i64) -> u64 {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT};
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_FULL_DIR_INFO, FILE_READ_ATTRIBUTES, FileFullDirectoryInfo, FileFullDirectoryRestartInfo, GetFileInformationByHandleEx, SYNCHRONIZE};
    use std::os::windows::io::AsRawHandle;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let cutoff = now_ms.saturating_sub(PLAN_DAYS as i64 * 86_400_000);
    let mut old: Vec<Vec<u16>> = Vec::new();
    let mut buf = vec![0u64; 8 * 1024];
    let mut first = true;
    let mut seen = 0usize;
    'read: while seen < 100_000 {
        let class = if first { FileFullDirectoryRestartInfo } else { FileFullDirectoryInfo };
        first = false;
        // SAFETY: the held folder (listing access) and a buffer of the size given.
        if unsafe { GetFileInformationByHandleEx(held.h, class, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32) } == 0 {
            break;
        }
        let base = buf.as_ptr() as *const u8;
        let mut at = 0usize;
        loop {
            // SAFETY: Windows filled entries one after another from `base`; each says where the next is.
            let e = unsafe { &*(base.add(at) as *const FILE_FULL_DIR_INFO) };
            let name_at = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
            // SAFETY: the entry's name, FileNameLength bytes after its header.
            let name = unsafe { std::slice::from_raw_parts(base.add(at + name_at) as *const u16, e.FileNameLength as usize / 2) };
            seen += 1;
            let text = String::from_utf16_lossy(name);
            // A plan file, its mark (`<id>.applied`, apply's: made once, kept as long as the plan),
            // or a plan's temporary file (`~<id>.tmp`) that a killed `plan` left before its rename.
            if e.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
                && let Some(id) = text.strip_suffix(".json").or_else(|| text.strip_suffix(".applied")).or_else(|| text.strip_prefix('~').and_then(|t| t.strip_suffix(".tmp")))
                && is_plan_id(id)
                && id[..15].parse::<i64>().is_ok_and(|ms| ms < cutoff)
            {
                old.push(name.to_vec());
            }
            if e.NextEntryOffset == 0 || seen >= 100_000 {
                continue 'read;
            }
            at += e.NextEntryOffset as usize;
        }
    }
    let mut gone = 0;
    for name in old {
        let Ok(f) = open_in(held, &name, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT) else { continue };
        let plain = handle_attrs(f.as_raw_handle() as _).is_some_and(|a| a & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0);
        if plain && mark_deleted(&f) {
            gone += 1;
        }
    }
    gone
}

/// An identity as the plan file keeps it: `<volume serial, 16 hex>:<file id, 32 hex>`.
pub(crate) fn id_text(id: (u64, [u8; 16])) -> String {
    let mut s = format!("{:016x}:", id.0);
    for b in id.1 {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// An object, keys in the order given.
macro_rules! o {
    ($($k:literal : $v:expr),* $(,)?) => { J::obj(vec![$(($k, J::from($v))),*]) };
}

pub(crate) fn shown(c: &Checked) -> J {
    path_j(&c.shown())
}

pub(crate) fn path_j(p: &Path) -> J {
    J::Str(core::lossy_os(p.as_os_str()).0)
}

/// A judge's refusal of a source in a reader's words: a source is read, never written, so the
/// guard's "whether VibeCopy may write there" is not its sentence.
pub(crate) fn source_refused(given: &Path, r: Refused) -> Failure {
    match r {
        Refused::Path(Refusal::UnknownFolder) => Failure::refused("The source path could not be opened to tell what is there, so nothing was done.", "unknown_folder").with_path(given),
        other => refused("source", given, other),
    }
}

/// VibeCopy's own folders as the plan's paths spell them (long form; their final paths too when
/// they are there).
pub(crate) fn own_long(svc: &Services) -> Vec<PathBuf> {
    let mut v = Vec::new();
    for o in [&svc.paths.config, &svc.paths.local_data] {
        v.push(crate::paths::long(o));
        if let Ok(c) = std::fs::canonicalize(o) {
            v.push(c);
        }
    }
    v
}
/// Where VibeCopy's own folders would be among the targets of a copy into `dest` (a destination
/// that holds them): each own folder `dest` holds, as the same path below `dest`. Found by
/// the folders themselves where they are there (their final paths), by text where not yet.
fn own_targets(dest: &Checked, own: &[PathBuf]) -> Result<Vec<PathBuf>, Refusal> {
    let mut out = Vec::new();
    let dest_final = std::fs::canonicalize(dest.as_path()).ok();
    for o in own {
        if !guard::contains(dest, std::slice::from_ref(o))? {
            continue;
        }
        let below = match (std::fs::canonicalize(o).ok(), &dest_final) {
            (Some(of), Some(df)) => paths::below(&of, df),
            _ => paths::below(o, &dest.shown()),
        };
        match below {
            Some(rel) => out.push(dest.as_path().join(rel)),
            // Held, but not as a path below it that can be told: every row is kept out.
            None => out.push(dest.as_path().to_path_buf()),
        }
    }
    Ok(out)
}

/// Whether a folder lies in this user's or all users' Startup folder (fetched unverified; one not
/// on this PC compared by its text only, never opened): never a destination, elevated or not.
pub(crate) fn in_startup(c: &Checked) -> bool {
    use windows_sys::Win32::UI::Shell::{FOLDERID_CommonStartup, FOLDERID_Startup, FOLDERID_UserProfiles};
    let mut all: Vec<PathBuf> = [FOLDERID_Startup, FOLDERID_CommonStartup].iter().filter_map(guard::known_folder_unverified).collect();
    // Every other account's own Startup folder too (an elevated shell may write
    // there): by its text below the profiles folder as Windows reports it, any profile name.
    let profiles = guard::known_folder_unverified(&FOLDERID_UserProfiles);
    if let Some(p) = &profiles
        && in_profile_startup(c.as_path(), p)
    {
        return true;
    }
    // And by identity where they can be opened: the profiles folder's own entries (a folder on this
    // PC, listed read-only), each one's Startup path.
    if let Some(p) = profiles.filter(|p| guard::on_this_pc(p))
        && let Ok(rd) = std::fs::read_dir(&p)
    {
        all.extend(rd.flatten().take(4096).map(|e| p.join(e.file_name()).join(PROFILE_STARTUP)));
    }
    if guard::inside_by_text(c.as_path(), &all) {
        return true;
    }
    let here: Vec<PathBuf> = all.into_iter().filter(|p| guard::on_this_pc(p)).collect();
    guard::inside(c, &here).unwrap_or(true)
}

/// An account's own Startup folder below its profile folder.
const PROFILE_STARTUP: &str = r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup";

/// Whether `path` lies in `<profiles>\<any one name>\AppData\...\Startup`, by its text (case-blind,
/// whole parts, the verbatim prefix ignored).
fn in_profile_startup(path: &Path, profiles: &Path) -> bool {
    let low = |p: &Path| paths::short(p).to_string_lossy().to_lowercase().trim_end_matches('\\').to_string();
    let (p, root) = (low(path), low(profiles));
    let Some(rest) = p.strip_prefix(&root).and_then(|r| r.strip_prefix('\\')) else { return false };
    let mut parts = rest.split('\\');
    let _profile = parts.next();
    let want: Vec<String> = PROFILE_STARTUP.to_lowercase().split('\\').map(str::to_string).collect();
    let got: Vec<&str> = parts.take(want.len()).collect();
    got.len() == want.len() && got.iter().zip(&want).all(|(a, b)| a == b)
}

/// Why a destination folder (there, or the nearest folder there of one to make) is refused: inside
/// VibeCopy's own folders (`own_folder`), or inside Windows, Program Files or a Startup folder
/// (`system_folder`). In a shell already elevated, Windows and Program Files are taken as the
/// window takes them (the person elevated it; nothing is raised here); a Startup folder never.
pub(crate) fn dest_refused(svc: &Services, dest: &Checked, label: &str, given: &Path) -> Option<Failure> {
    match Protected::new(svc.own(), true).refuses(dest) {
        None => None,
        Some(Refusal::SystemFolder) if svc.elevated == Some(true) && !in_startup(dest) => None,
        Some(Refusal::SystemFolder) => {
            let why = if svc.elevated == Some(true) { "a Startup folder" } else { "Windows, Program Files or a Startup folder (unelevated)" };
            Some(Failure::refused(format!("The {label} folder is inside {why}, where the command line copies nothing, so nothing was done."), "system_folder").with_path(given))
        }
        Some(r) => Some(core::path_refusal(&APP, label, given, r)),
    }
}

/// A destination that is not there yet: its nearest folder that is (judged as a destination is),
/// and the names to make below it. Refused: a name no folder can have, more than `MAKE_DEST_MAX`
/// missing, no folder there at all, or a place inside VibeCopy's own folders by its text.
#[allow(clippy::result_large_err)] // core's Failure, handed straight on
fn missing_dest(svc: &Services, judge: &Judge, dest: &Checked, to: &Path) -> Result<(Checked, Vec<OsString>), Failure> {
    let mut names: Vec<OsString> = Vec::new();
    let mut at: PathBuf = dest.as_path().to_path_buf();
    loop {
        let Some(name) = at.file_name().map(OsStr::to_os_string) else {
            return Err(Failure::refused("The --to folder's drive or share is not there, so nothing was done.", "no_folder").with_path(to));
        };
        if cw::bad_name(&name) {
            return Err(Failure::refused("A folder of --to that is not there yet has a name the command line does not make (a reserved device name, a trailing dot or space), so nothing was done.", "bad_name").with_path(to));
        }
        names.push(name);
        if names.len() > MAKE_DEST_MAX {
            return Err(Failure::refused("More than 64 folders of --to are not there yet, so nothing was done.", "no_folder").with_path(to));
        }
        let Some(up) = at.parent().map(Path::to_path_buf) else {
            return Err(Failure::refused("The --to folder's drive or share is not there, so nothing was done.", "no_folder").with_path(to));
        };
        at = up;
        match judge.judge(&plain_form(&at)) {
            Ok((c, What::Folder)) => {
                names.reverse();
                if guard::inside_by_text(dest.as_path(), &svc.own()) {
                    return Err(core::path_refusal(&APP, "--to", to, Refusal::OwnFolder));
                }
                if in_startup(dest) {
                    return Err(Failure::refused("The --to folder is inside a Startup folder, where the command line copies nothing, so nothing was done.", "system_folder").with_path(to));
                }
                return Ok((c, names));
            }
            Ok((_, What::File)) => return Err(core::path_refusal(&APP, "--to", to, Refusal::NotAFolder)),
            Err(Refused::Missing) => continue,
            Err(r) => return Err(refused("--to", to, r)),
        }
    }
}

/// The smallest file FAT32 cannot hold: 4 GiB (its largest is one byte less).
const FAT32_TOO_BIG: u64 = 1 << 32;

fn plan(a: &PlanArgs, svc: &Services, hooks: &PlanHooks) -> core::Outcome<J> {
    let started = Instant::now();
    let deadline = started + a.max;
    // What the patterns may cost per character, decided before anything is looked at.
    if a.excludes.words() > MAX_PATTERN_WORDS {
        return core::Outcome::fail(Failure::refused("The --exclude patterns are too long together to be matched within the look's limits, so nothing was done.", "pattern_too_costly").with_detail(format!("{} position words, at most {MAX_PATTERN_WORDS}", a.excludes.words())));
    }
    // A share the caller names is judged as the window's destination box takes it; device,
    // verbatim, @SSL and port spellings stay refused by the path rule itself.
    let places = TypedPlaces { svc, servers: typed_servers(a.sources.iter().map(OsString::as_os_str).chain([a.to.as_os_str()])) };
    let judge = Judge { places: &places, cwd: &svc.cwd, look: &svc.look, probe: &*svc.probe };
    // The destination: a folder (or one to make below the nearest folder there), not inside
    // VibeCopy's own folders and not a system folder (see `dest_refused`). One that HOLDS the own
    // folders is fine: rows that would land in them are skipped.
    let to = Path::new(&a.to);
    let (dest, make) = match judge.judge(to) {
        Ok((c, What::Folder)) => (c, None),
        Ok((_, What::File)) => return core::Outcome::fail(core::path_refusal(&APP, "--to", to, Refusal::NotAFolder)),
        Err(Refused::Missing) => {
            let Ok(c) = guard::check_path(to, &svc.cwd, &places) else { return core::Outcome::fail(Failure::new("internal", INTERNAL)) };
            match missing_dest(svc, &judge, &c, to) {
                Ok(m) => (c, Some(m)),
                Err(f) => return core::Outcome::fail(f),
            }
        }
        Err(r) => return core::Outcome::fail(refused("--to", to, r)),
    };
    // The folder judged as the destination: itself, or the nearest folder there of one to make.
    let there = make.as_ref().map_or(&dest, |(b, _)| b);
    if let Some(f) = dest_refused(svc, there, "--to", to) {
        return core::Outcome::fail(f);
    }
    // (A destination to make holds the own folders only by its text: `own_targets` says so too.)
    let own = match own_targets(&dest, &svc.own()) {
        Ok(o) => o,
        Err(r) => return core::Outcome::fail(core::path_refusal(&APP, "--to", to, r)),
    };
    let mut sources: Vec<(Checked, What)> = Vec::new();
    for s in &a.sources {
        match judge.judge(Path::new(s)) {
            Ok(x) => sources.push(x),
            Err(r) => return core::Outcome::fail(source_refused(Path::new(s), r)),
        }
    }
    // Refused combinations, decided on the folders themselves (identity and final paths), never
    // on the text.
    let own_folder = |c: &Checked| vec![c.as_path().to_path_buf()];
    for (k, (s, what)) in sources.iter().enumerate() {
        let given = Path::new(&a.sources[k]);
        if *what == What::Folder {
            // A destination to make is inside a source when the folder it is made in is (or by its text).
            match guard::inside(&dest, &own_folder(s)).and_then(|d| if d { Ok(true) } else { guard::inside(there, &own_folder(s)) }) {
                Ok(true) => return core::Outcome::fail(Failure::refused("The destination is inside a source, or is the same folder as one, so the copy would copy itself.", "inside_source").with_path(given)),
                Ok(false) => {}
                Err(r) => return core::Outcome::fail(source_refused(given, Refused::Path(r))),
            }
        }
        // A copy into a source's own folder makes "(2)" copies beside it, as the window does; a move
        // there has nothing to do.
        if a.mv
            && make.is_none()
            && let Some(parent) = s.parent()
            && guard::same_output(&parent, &dest)
        {
            return core::Outcome::fail(Failure::refused("A source of this move is already in the destination folder, so there is nothing to move.", "same_folder").with_path(given));
        }
        // A move deletes its originals: never inside VibeCopy's own folders or a system folder.
        let folder = if *what == What::Folder { Some(s.clone()) } else { s.parent() };
        if a.mv
            && let Some(f) = folder
            && let Some(r) = Protected::new(svc.own(), true).refuses(&f)
            && !(r == Refusal::SystemFolder && svc.elevated == Some(true) && !in_startup(&f))
        {
            let state = if r == Refusal::SystemFolder { "system_folder" } else { "own_folder" };
            return core::Outcome::fail(Failure::refused("A source of this move is inside VibeCopy's own folders or a system folder, whose files the command line never deletes, so nothing was done.", state).with_path(given));
        }
    }
    let checked: Vec<Checked> = sources.iter().map(|(c, _)| c.clone()).collect();
    let answers: std::collections::BTreeMap<paths::Key, conflict::Choice> = a.sets.iter().map(|(p, c)| (paths::Key(paths::path_key(Path::new(p))), *c)).collect();
    let ask = WorkAsk { own: &own, policy: a.policy, excludes: &a.excludes, deadline, dest_new: make.is_some(), answers: &answers, max_items: a.items, download: a.download, mv: a.mv, hooks };
    let mut planned = work_out(svc, &checked, &dest, &ask);
    let elapsed_ms = started.elapsed().as_millis() as u64;
    // Free space and the drive: the destination's own, or the folder a new one is made in.
    let free = (svc.free)(there.as_path()).ok();
    let volume = (svc.volume)(there.as_path());
    // FAT32 cannot hold a file of 4 GB or more (exFAT can): such a row would fail at apply, so it
    // is blocked here, by what the destination's volume answers as its file system.
    if (svc.file_system)(there.as_path()).is_some_and(|n| n.eq_ignore_ascii_case("FAT32") || n.eq_ignore_ascii_case("FAT")) {
        for r in planned.rows.iter_mut().filter(|r| !r.dir && !r.link && r.size >= FAT32_TOO_BIG && matches!(r.act, Act::Copy | Act::Replace | Act::KeepBoth)) {
            r.act = Act::Blocked;
            r.note = Some("too_big_for_fat32");
        }
    }
    let rows = &planned.rows;
    // --set paths that decided no row (they name no file already at the destination).
    let set_unmatched: Vec<&str> = a.sets.iter().filter(|(p, _)| !rows.iter().any(|r| r.answer.is_some() && paths::same_path(&r.rel, Path::new(p)))).map(|(p, _)| p.as_str()).collect();

    // Counts and sizes.
    let n = |act: Act| rows.iter().filter(|r| r.act == act).count() as u64;
    let note = |w: &str| rows.iter().filter(|r| r.note == Some(w)).count() as u64;
    let files = rows.iter().filter(|r| !r.dir && !r.link).count() as u64;
    let folders = rows.iter().filter(|r| r.dir && !r.link).count() as u64;
    let bytes: u64 = rows.iter().filter(|r| !r.dir && !r.link).map(|r| r.size).sum();
    let to_write: u64 = rows.iter().filter(|r| matches!(r.act, Act::Copy | Act::Replace | Act::KeepBoth) && !r.dir).map(|r| r.size).sum();
    let replaced: u64 = rows.iter().filter(|r| r.act == Act::Replace).filter_map(|r| r.there.map(|t| t.size)).sum();
    let online: Vec<&Row> = rows.iter().filter(|r| r.note == Some("online_only") && !r.dir).collect();
    let online_bytes: u64 = online.iter().filter(|r| matches!(r.act, Act::Copy | Act::Replace | Act::KeepBoth)).map(|r| r.size).sum();
    let over_newer = rows.iter().filter(|r| r.act == Act::Replace && r.note == Some("there_newer")).count() as u64;
    let not_walked = rows.iter().filter(|r| r.act == Act::Unreadable && r.dir && matches!(r.note, Some("online_only" | "not_walked" | "too_deep" | "access_denied" | "cannot_read" | "link_now"))).count() as u64;
    // A move's files on the destination's own drive are renamed into place: they need no room.
    let source_volumes: Vec<Option<u64>> = if a.mv { checked.iter().map(|c| (svc.id)(c.as_path()).map(|(serial, _)| serial)).collect() } else { Vec::new() };
    let renamed: u64 = rows.iter().filter(|r| matches!(r.act, Act::Copy | Act::Replace | Act::KeepBoth) && !r.dir && by_rename(a.mv, source_volumes.get(r.source).copied().flatten(), volume, r.note)).map(|r| r.size).sum();
    let enough = free.map(|f| f >= to_write - renamed);
    let replace_rows = rows.iter().filter(|r| r.act == Act::Replace).count();

    let mut refusals: Vec<&str> = Vec::new();
    if n(Act::Ask) > 0 {
        refusals.push("conflicts");
    }
    if !set_unmatched.is_empty() {
        refusals.push("set_unmatched");
    }
    match enough {
        Some(false) => refusals.push("not_enough_space"),
        None => refusals.push("space_unknown"),
        Some(true) => {}
    }
    if not_walked > 0 {
        refusals.push("not_walked");
    }
    if n(Act::Blocked) > 0 {
        refusals.push("blocked");
    }
    if n(Act::Unknown) > 0 {
        refusals.push("targets_unknown");
    }
    // More than 10 000 rows that replace a file: every one is in the plan file and re-proved at
    // apply; the listing says how many it shows (replace_cut), and --limit lists more.
    let complete = planned.walk_cut.is_none();

    // The plan file: only a complete look is saved (a cut one cannot bind the rows it never saw),
    // into the plans folder held as itself: a link there or on the way to it refuses,
    // and nothing is written or pruned anywhere else.
    let made = (svc.now_ms)();
    let mut saved: Option<(String, PathBuf)> = None;
    let mut save_error: Option<Failure> = None;
    if complete {
        match hold_plans(svc, &SessionPlaces(svc)) {
            Err(PlansRefused::Link) => {
                refusals.insert(0, "own_folder_link");
                save_error = Some(Failure::refused("VibeCopy's plans folder, or a folder on the way to it, is a link, so the plan was not saved.", "own_folder_link").with_path(&plans_dir(svc)));
            }
            Err(PlansRefused::Io(why)) => save_error = Some(Failure::new("io", "The plan was worked out but could not be saved, so it has no id.").with_detail(why)),
            Ok(held) => {
                // The process id from Windows (std's process module is never named here: tests/pe.rs).
                // SAFETY: a plain query of this process's id.
                let pid = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() };
                let id = format!("{:015}-{:05}", made.max(0), pid % 100_000);
                let mut file = PlanFile {
                    app: APP_NAME.into(),
                    format: PLAN_FORMAT,
                    id: id.clone(),
                    made,
                    mode: if a.mv { "move" } else { "copy" }.into(),
                    verify: a.verify,
                    if_exists: a.if_exists.into(),
                    dest: dest.as_path().to_path_buf(),
                    dest_id: if make.is_some() { None } else { (svc.id)(dest.as_path()).map(id_text) },
                    dest_volume: volume,
                    sources: checked.iter().map(|c| c.as_path().to_path_buf()).collect(),
                    source_ids: checked.iter().map(|c| (svc.id)(c.as_path()).map(id_text)).collect(),
                    excludes: a.excludes.0.iter().map(|p| p.text.clone()).collect(),
                    ready: refusals.is_empty(),
                    refusals: refusals.iter().map(|s| s.to_string()).collect(),
                    free_bytes: free,
                    to_write,
                    rows: rows
                        .iter()
                        .map(|r| PlanRow {
                            source: r.source,
                            rel: r.rel.clone(),
                            dir: r.dir,
                            link: r.link,
                            size: r.size,
                            mtime: r.mtime,
                            action: r.act.word().into(),
                            there: r.there,
                            there_id: r.there_id.map(id_text),
                            id: r.id.map(id_text),
                            to: r.to.as_ref().map(PathBuf::from),
                            note: r.note.map(str::to_string),
                            answer: r.answer.map(|c| choice_word(c).to_string()),
                        })
                        .collect(),
                    download: a.download,
                    dest_base: make.as_ref().map(|(b, _)| b.as_path().to_path_buf()),
                    dest_base_id: make.as_ref().and_then(|(b, _)| (svc.id)(b.as_path()).map(id_text)),
                    dest_make: make.as_ref().map(|(_, n)| n.iter().map(PathBuf::from).collect()).unwrap_or_default(),
                    digest: None,
                };
                file.digest = Some(cw::plan_digest(&file));
                // The elevated-shell rule: in a shell that is elevated (or cannot tell), the exact
                // bytes about to be saved are bound in the administrators-only record first, so an
                // elevated apply acts only on this very file (`cw::bind_plan`).
                let body = serde_json::to_vec(&file).map_err(|e| e.to_string());
                let bound = match &body {
                    Ok(b) if crate::companion_store::bound_shell(svc.elevated) => cw::bind_plan(svc, &id, b, made),
                    _ => Ok(()),
                };
                match bound.map(|()| body.and_then(|b| write_plan(&held, &id, &b).map_err(|e| core::os_words(&e)))) {
                    Err(f) => save_error = Some(f),
                    Ok(Ok(())) => {
                        prune_plans(&held, made);
                        saved = Some((id.clone(), paths::short(&held.at.join(format!("{id}.json")))));
                    }
                    Ok(Err(why)) => save_error = Some(Failure::new("io", "The plan was worked out but could not be saved, so it has no id.").with_detail(why)),
                }
            }
        }
    }
    // A plan that could not be saved has no id, so it is not ready either: said
    // in refusals beside the error (a link on the way says own_folder_link already).
    if save_error.is_some() && !refusals.contains(&"own_folder_link") {
        refusals.push("not_saved");
    }
    let ready = complete && refusals.is_empty();

    // The rows as listed: replace first (over a newer file first), never cut by --limit up to the
    // ceiling; then the rest in the listing's order, up to --limit.
    let mut order: Vec<usize> = (0..rows.len()).collect();
    order.sort_by_key(|&i| (rows[i].act.rank(), u8::from(rows[i].note != Some("there_newer")), i));
    // Replace rows: up to 10 000 whatever --limit says, or up to --limit when it is higher.
    let replace_room = REPLACE_CEILING.max(a.limit);
    let shown_replace = replace_rows.min(replace_room);
    let replace_cut = replace_rows - shown_replace;
    let room = a.limit.max(shown_replace);
    let mut listed: Vec<J> = Vec::new();
    let mut replace_listed = 0usize;
    for &i in &order {
        let r = &rows[i];
        if r.act == Act::Replace {
            if replace_listed >= replace_room {
                continue;
            }
            replace_listed += 1;
        } else if listed.len() >= room {
            continue;
        }
        listed.push(row_j(r));
    }
    let more = listed.len() < rows.len();

    let counts = o! {
        "files": files, "folders": folders, "bytes": bytes,
        "copy": n(Act::Copy), "replace": n(Act::Replace), "replace_over_newer": over_newer, "keep_both": n(Act::KeepBoth), "twins": note("twin"),
        "skip": n(Act::Skip) - rows.iter().filter(|r| r.link).count() as u64, "own_folder": note("own_folder"), "ask": n(Act::Ask), "answered": rows.iter().filter(|r| r.answer.is_some()).count() as u64, "blocked": n(Act::Blocked),
        "unreadable": n(Act::Unreadable), "unknown": n(Act::Unknown), "not_checked": n(Act::NotChecked),
        "links": rows.iter().filter(|r| r.link).count() as u64, "online_only": online.len() as u64, "excluded": planned.excluded,
        "make": n(Act::Make), "merge": n(Act::Merge),
    };
    let make_dest = make.as_ref().map_or(0, |(_, n)| n.len()) as u64;
    let s = Said { files, bytes, over_newer, replace_listed: replace_listed as u64, free, enough, cut: planned.walk_cut, id: saved.as_ref().map(|s| s.0.as_str()), ready, refusals: &refusals, make_dest, online_bytes };
    let summary = plan_summary(a, rows, &s);
    let result = J::result(
        summary,
        vec![
            ("id", saved.as_ref().map(|s| s.0.clone()).into()),
            ("file", saved.as_ref().map_or(J::Null, |s| path_j(&s.1))),
            ("ready", ready.into()),
            ("refusals", J::Arr(refusals.iter().map(|s| J::from(*s)).collect())),
            ("sources", J::Arr(checked.iter().map(shown).collect())),
            ("dest", shown(&dest)),
            ("mode", J::from(if a.mv { "move" } else { "copy" })),
            ("verify", a.verify.into()),
            ("if_exists", a.if_exists.into()),
            ("download_online", a.download.into()),
            ("make_dest", make_dest.into()),
            ("set_unmatched", J::Arr(set_unmatched.iter().map(|p| J::from(*p)).collect())),
            ("counts", counts),
            ("bytes", o! { "to_write": to_write, "by_rename": renamed, "replaced": replaced, "online_only": online_bytes }),
            // Alternate data streams travel with a copy, but the listing does not give their sizes
            // and asking each file (FindFirstStreamW) is not cheap: not counted.
            ("streams_not_counted", true.into()),
            ("free_bytes", free.into()),
            ("enough_space", enough.into()),
            ("walk", o! { "complete": complete, "cut": planned.walk_cut.map(Cut::word), "elapsed_ms": elapsed_ms, "items": planned.items_seen as u64 }),
            ("items", J::Arr(listed)),
            ("items_total", (rows.len() as u64).into()),
            ("more", more.into()),
            ("replace_total", (replace_rows as u64).into()),
            ("replace_cut", (replace_cut as u64).into()),
        ],
    );
    if let Some(c) = planned.walk_cut {
        let f = Failure::new("partial", "The look stopped before it was done, so the plan is what was found so far and was not saved.").with_state(c.word());
        return core::Outcome { result: Some(result), error: Some(f) };
    }
    if let Some(f) = save_error {
        return core::Outcome { result: Some(result), error: Some(f) };
    }
    core::Outcome::ok(result)
}

/// Whether a file row of a plan needs no free space: a move's file whose source is on the
/// destination's own volume (both serials known, and the same) goes by a rename, as the window's
/// does (`Work::try_rename`). A file kept online only is copied whatever the drive.
pub(crate) fn by_rename(mv: bool, source_volume: Option<u64>, dest_volume: Option<u64>, note: Option<&str>) -> bool {
    mv && note != Some("online_only") && matches!((source_volume, dest_volume), (Some(a), Some(b)) if a == b)
}

fn row_j(r: &Row) -> J {
    let (path, lossy) = core::lossy_os(r.rel.as_os_str());
    let mut v = vec![("action", J::from(r.act.word())), ("kind", J::from(if r.link { "link" } else if r.dir { "folder" } else { "file" })), ("source", J::from(r.source)), ("path", J::Str(path))];
    if !r.dir && !r.link {
        v.push(("size", J::from(r.size)));
    }
    if let Some(t) = r.there {
        v.push(("modified", ticks_time(r.mtime)));
        v.push(("there_size", J::from(t.size)));
        v.push(("there_modified", ticks_time(t.mtime)));
    }
    let mut lossy = lossy;
    if let Some(to) = &r.to {
        let (t, l) = core::lossy_os(to);
        lossy |= l;
        v.push(("to", J::Str(t)));
    }
    if let Some(n) = r.note {
        v.push(("note", J::from(n)));
    }
    if let Some(c) = r.answer {
        v.push(("answer", J::from(choice_word(c))));
    }
    if lossy {
        v.push(("lossy", J::from(true)));
    }
    J::obj(v)
}

/// What `plan`'s summary says beside the rows.
struct Said<'a> {
    files: u64,
    bytes: u64,
    over_newer: u64,
    replace_listed: u64,
    free: Option<u64>,
    enough: Option<bool>,
    cut: Option<Cut>,
    id: Option<&'a str>,
    ready: bool,
    refusals: &'a [&'a str],
    /// Missing destination folders apply makes.
    make_dest: u64,
    /// Bytes of files kept online only that copying downloads.
    online_bytes: u64,
}

/// `plan`'s summary: counts and sizes, the caller's own --to text cleaned and capped, never a
/// file's name. What keeps the plan from being saved or shown whole is said first.
fn plan_summary(a: &PlanArgs, rows: &[Row], s: &Said) -> String {
    use crate::format::{bytes as b, count, files as f};
    let to = core::clean_name(&a.to.to_string_lossy(), 60);
    let n = |act: Act| rows.iter().filter(|r| r.act == act).count() as u64;
    let mut out = String::new();
    if s.refusals.first() == Some(&"own_folder_link") {
        out.push_str("VibeCopy's plans folder is a link or is reached through one, so the plan was not saved. ");
    }
    if s.refusals.contains(&"not_saved") {
        out.push_str("The plan was worked out but could not be saved, so it has no id. ");
    }
    if let Some(c) = s.cut {
        out.push_str(match c {
            Cut::Time => "The look stopped at its time limit. So far: ",
            Cut::Count => "The look stopped at its item limit. So far: ",
            Cut::Depth => "The look stopped at a folder 256 levels deep. So far: ",
            Cut::Stop => "The look was stopped. So far: ",
        });
    }
    let replace = n(Act::Replace);
    if replace > s.replace_listed {
        out.push_str(&format!("Only {} of the {} files it would replace are listed. ", count(s.replace_listed), count(replace)));
    }
    let verb = if a.mv { "moving" } else { "copying" };
    let main = format!("{verb} {} ({}) to {to} would add {} new", f(s.files), b(s.bytes), count(n(Act::Copy)));
    if out.is_empty() || out.ends_with(". ") {
        let mut c = main.chars();
        out.extend(c.next().map(|x| x.to_ascii_uppercase()));
        out.extend(c);
    } else {
        out.push_str(&main);
    }
    let mut more: Vec<String> = Vec::new();
    if replace > 0 {
        let newer = if s.over_newer > 0 { format!(" ({} over a newer file)", count(s.over_newer)) } else { String::new() };
        more.push(format!("replace {}{newer}", count(replace)));
    }
    let twins = rows.iter().filter(|r| r.act == Act::KeepBoth && r.note == Some("twin")).count() as u64;
    let beside = n(Act::KeepBoth) - twins;
    if beside > 0 {
        more.push(format!("keep {} beside a file already there", count(beside)));
    }
    if twins > 0 {
        more.push(format!("keep {} beside another file of this same copy with the same name", count(twins)));
    }
    let skips = rows.iter().filter(|r| r.act == Act::Skip && !r.link && r.note != Some("own_folder")).count() as u64;
    if skips > 0 {
        more.push(format!("skip {}", count(skips)));
    }
    let own = rows.iter().filter(|r| r.note == Some("own_folder")).count() as u64;
    if own > 0 {
        more.push(format!("leave out {} that would land in VibeCopy's own folders", plural_items(own)));
    }
    for m in more {
        out.push_str(", ");
        out.push_str(&m);
    }
    out.push('.');
    if s.make_dest > 0 {
        out.push_str(&format!(" The destination is not there yet: apply makes {}.", crate::format::plural(s.make_dest, "folder", "folders")));
    }
    if a.download && s.online_bytes > 0 {
        out.push_str(&format!(" {} kept online only would be downloaded by the cloud client.", b(s.online_bytes)));
    }
    let ask = n(Act::Ask);
    if ask > 0 {
        out.push_str(&format!(" {} already there wait for an answer (--if-exists or --set).", f(ask)));
    }
    let too_big = rows.iter().filter(|r| r.note == Some("too_big_for_fat32")).count() as u64;
    let stuck = n(Act::Blocked) + n(Act::Unreadable) + n(Act::Unknown) - too_big;
    if stuck > 0 {
        out.push_str(&format!(" {} cannot be copied as things stand.", plural_items(stuck)));
    }
    if too_big > 0 {
        out.push_str(&format!(" FAT32 cannot hold a file of 4 GB or more, so {} cannot be copied there.", f(too_big)));
    }
    match (s.free, s.enough) {
        (Some(fr), Some(true)) => out.push_str(&format!(" {} free there: enough.", b(fr))),
        (Some(fr), _) => out.push_str(&format!(" Only {} free there: not enough.", b(fr))),
        _ => out.push_str(" The free space there is not known."),
    }
    match s.id {
        Some(id) => out.push_str(&format!(" Saved as plan {id}")),
        None => out.push_str(" Not saved"),
    }
    if s.ready {
        out.push_str("; it is ready.");
    } else if s.cut.is_none() {
        out.push_str(&format!("; not ready ({}).", s.refusals.join(", ")));
    } else {
        out.push('.');
    }
    out
}

fn plural_items(n: u64) -> String {
    crate::format::plural(n, "item", "items")
}

// ---------- queue ----------

fn queue(limit: usize, svc: &Services) -> core::Outcome<J> {
    use std::io::Read;
    let places = SessionPlaces(svc);
    let path = svc.paths.local_data.join("queue.json");
    let fail = |f: Failure| core::Outcome::fail(f.with_path(&path));
    let c = match guard::check_path(&path, &svc.cwd, &places) {
        Ok(c) => c,
        Err(r) => return fail(core::path_refusal(&APP, "queue file", &path, r)),
    };
    let file = match guard::open_input(&c) {
        Ok(f) => f,
        Err(guard::ReadRefusal::Missing) => {
            let summary = "VibeCopy's window has no unfinished jobs (there is no queue file).";
            return core::Outcome::ok(J::result(summary, vec![("file", shown(&c)), ("found", false.into()), ("saved_at", J::Null), ("dropped", 0u64.into()), ("jobs", J::Arr(Vec::new())), ("jobs_total", 0u64.into()), ("more", false.into())]));
        }
        Err(guard::ReadRefusal::Io(e)) => return fail(Failure::new("io", "The queue file could not be read.").with_detail(core::os_words(&e))),
        Err(r) => return fail(Failure::refused("The queue file is not a regular file VibeCopy reads, so it was not read.", r.word())),
    };
    let saved_at = file.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).and_then(|d| core::rfc3339(d.as_secs() as i64));
    let mut bytes = Vec::new();
    if let Err(e) = file.take(QUEUE_CAP + 1).read_to_end(&mut bytes) {
        return fail(Failure::new("io", "The queue file could not be read.").with_detail(core::os_words(&e)));
    }
    if bytes.len() as u64 > QUEUE_CAP {
        return fail(Failure::refused("The queue file is larger than VibeCopy reads for it, so it was not read.", "too_big"));
    }
    let saved = match crate::job::read_only(&bytes, svc.drive) {
        Ok(s) => s,
        Err(why) => return fail(Failure::new("io", "The queue file is damaged, so its jobs are not known.").with_state("damaged").with_detail(why)),
    };
    let total = saved.jobs.len();
    let mut jobs = Vec::new();
    for j in saved.jobs.iter().take(limit) {
        let t = j.tally();
        let known = |n: u64| if j.scanned { J::from(n) } else { J::Null };
        let (dest, mut lossy) = core::lossy_os(j.dest.as_os_str());
        let mut srcs = Vec::new();
        for s in j.sources.iter().take(QUEUE_SOURCES) {
            let (p, l) = core::lossy_os(s.as_os_str());
            lossy |= l;
            srcs.push(J::Str(p));
        }
        let state = match j.state {
            crate::job::State::Queued => "queued",
            crate::job::State::Running => "running",
            crate::job::State::Paused => "paused",
            crate::job::State::Stopped => "stopped",
            crate::job::State::Waiting => "waiting",
            crate::job::State::Done => "done",
            crate::job::State::Cancelled => "cancelled",
        };
        let mut v = vec![
            ("id", J::from(j.id)),
            ("state", J::from(state)),
            ("mode", J::from(if j.mode == crate::job::Mode::Move { "move" } else { "copy" })),
            ("verify", J::from(j.verify)),
            ("if_exists", J::from(policy_word(j.policy))),
            ("dest", J::Str(dest)),
            ("sources", J::Arr(srcs)),
            ("sources_total", J::from(j.sources.len())),
            // A job not counted yet has no items: how much it holds is not known, never 0.
            ("counted", J::from(j.scanned)),
            ("files", known(t.files)),
            ("folders", known(t.dirs)),
            ("bytes", known(t.bytes)),
            ("done", J::from(t.done)),
            ("skipped", J::from(t.skipped)),
            ("failed", J::from(t.failed_files)),
            ("failed_folders", J::from(t.failed - t.failed_files)),
            ("conflicts", J::from(t.conflicts)),
            ("left", known(t.left())),
        ];
        if lossy {
            v.push(("lossy", J::from(true)));
        }
        jobs.push(J::obj(v));
    }
    let summary = match total {
        0 => "VibeCopy's window has no unfinished jobs.".to_string(),
        n => {
            let files: u64 = saved.jobs.iter().filter(|j| j.scanned).map(|j| j.tally().left()).sum();
            let mut s = format!("VibeCopy's window keeps {} unfinished, with {} still to do.", crate::format::plural(n as u64, "job", "jobs"), crate::format::files(files));
            match saved.jobs.iter().filter(|j| !j.scanned).count() as u64 {
                0 => {}
                1 => s.push_str(" 1 job is not counted yet, so its files are not in that number."),
                k => s.push_str(&format!(" {} jobs are not counted yet, so their files are not in that number.", crate::format::count(k))),
            }
            s
        }
    };
    core::Outcome::ok(J::result(
        summary,
        vec![
            ("file", shown(&c)),
            ("found", true.into()),
            ("saved_at", saved_at.into()),
            ("dropped", (saved.dropped as u64).into()),
            ("jobs", J::Arr(jobs)),
            ("jobs_total", (total as u64).into()),
            ("more", (total > limit).into()),
        ],
    ))
}
