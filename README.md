# VibeCopy

Copies and moves that finish: a queue you can pause and resume, with every file checked if you
like.

Drop files on the window, paste files you copied in Explorer, or send them from Explorer's
Send to menu, then pick where they go. Each job waits in a queue and you can pause it, even in the
middle of a big file, and pick it up later, after a restart too. A file that's already there gets
a sensible answer: ask, skip, overwrite, overwrite if older, or keep both. A file that fails gets a
plain reason, and the rest of the job carries on; Retry failed tries those again at the end.

Every copy is written under a temporary name first and renamed into place once it is complete,
so an app crash or cancel never leaves half a file under the real name, and a failed overwrite
keeps the old file.
Each copy's size and modified time are compared with its original. Turn on Verify and every copy
is also read back from the drive and compared with its original (SHA-256). A move deletes an
original only once its copy is in place and checked, and keeps it when the destination cannot hold
extra data stored with the file (alternate data streams; the Mark of the Web that downloads carry
does not count in the window).

It is written in Rust with a native Slint interface, with no browser engine inside, and uses
about 7 MB of memory when idle.

## What it does and doesn't do

- Copies and moves files and folders between local drives, USB sticks and network shares you
  can already open in Explorer. A move on the same drive is a rename.
- Runs one job at a time per destination drive (two copies onto one disk only fight each other),
  and jobs to different drives side by side, two at a time.
- Shows the overall progress on its taskbar button.
- Can be started from the command line: `VibeCopy.exe --to <destination> <files or folders...>`
  queues the job in the window and starts it at once, with the conflict rule you last picked.
- Has a command line for scripts and AI agents, `VibeCopy-cli.exe`: it previews a copy as a plan,
  carries out a plan (`apply`, with `undo` and `discard`) and reads the queue (see below).
- Doesn't replace Explorer's own copy, doesn't sync folders and doesn't schedule anything.

## From a script or an AI agent

`VibeCopy-cli.exe`, installed beside `VibeCopy.exe` (by default in
`%LOCALAPPDATA%\Programs\VibeCopy`), is VibeCopy for scripts and AI agents: a console program that
answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command line), so
`$x = & VibeCopy-cli.exe plan D:\Photos --to E:\Backup` in PowerShell waits for it and captures the
answer. `VibeCopy-cli.exe help` describes every command, option, field and error code, so an agent
that has never seen VibeCopy can use it from that alone. Every answer says whether the command line
ran `elevated` (it never elevates itself). `--out <file.json>` also writes the document to a file,
on every outcome but a wrong command line; it is refused before any work when its name does not
end in `.json`, when its folder does not exist, when it would land in VibeCopy's own folders (or,
elevated, in Windows, Program Files or a Startup folder), or when a file is already there (unless
`--overwrite`). A refusal carries a word in `error.state` (`exists`, `inside_source`, ...), never
advice.

| Command | What it does |
|---|---|
| `plan <source>... --to <folder> [--move] [--if-exists ask\|skip\|keep-both\|overwrite\|overwrite-older] [--set <path>=skip\|keep-both\|overwrite]... [--download-online] [--verify\|--no-verify] [--exclude <pattern>]... [--items N] [--limit N] [--max <time>]` | What copying (or moving) would do, without changing anything: each file and folder as a row (new, replace, keep both, skip, ask, blocked, unreadable), the files that would replace one already there first, how much would be written and whether it fits. The plan is saved under an id in VibeCopy's own data folder |
| `apply <plan id> [--verify] [--limit N] [--max <time>]` | Carries out that plan, once, exactly as planned: each row done as the plan says, or not at all (`changed`) when its source or target is no longer what the plan saw. Answers with the run's id |
| `start plan ...` / `start apply <plan id>` / `start resume <run>`, `status <run>`, `stop <run>`, `runs` | The same in the background, for a look or a copy that outlasts a caller's timeout: progress (items looked at; rows, bytes, the file being copied), a stop that ends the copy inside the file (that file starts again on resume), the list of runs |
| `resume <run or plan id> [--retry-failed]` | Carries on with a run that was paused (its time limit, a stop), cut short (a kill, the PC off) or stopped by a destination that went |
| `discard <run>` | Ends a paused or cut-short run: its temporary files go, what it copied stays |
| `undo <run>` | Takes a copy run back: deletes exactly the files and folders that run made, each only if it is still as made |
| `history [<run>]` | The command line's copy runs, newest first; with an id, its rows |
| `queue [--limit N]` | The window's unfinished jobs, read only from its queue file |
| `help`, `version` | Every command, option, default, example and result field; the app, its version, the contract version (2) and `elevated` |

Copying is two steps on purpose. `plan` changes nothing and says exactly what would happen; a file
already at the destination is decided by the rule you give (`--if-exists`) or by its own answer
(`--set Photos\2026\a.jpg=overwrite`, as the window's per-file question), and with `--if-exists ask`
(the default) a file with no answer keeps the plan from being `ready`. `apply` takes only a plan id
and trusts nothing in the plan file: the destination and every source are judged and reached again
and must be the very folders and files the plan saw (by identity, not by name), the free space is
measured again, and each row is checked right before it is done (the source file's identity, size
and time; the target absent as it was, or, for a replace, the very same file, held open with no
write sharing while it is compared and replaced in one step, and proved replaced afterwards). Each
row's action is decided again from the plan's rule, the row's own answer and the facts the plan
recorded and must be the plan's; the plan's mode, rule, answers, verify, sources and destination are
bound by a digest kept in the plan file, in apply's mark and in the run's record (an edited plan is
`plan_damaged`, an edited run record `run_damaged`). A plan is applied once and expires after 30
days. A plan made with `--move` moves: `apply` does what the plan says (`--move` on apply's line is
not needed, and is refused for a plan that copies). On one drive a move renames each file or folder
into place, as the window does (a folder goes whole only when it holds exactly what the plan moves);
across drives it deletes each original only after its copy is in place and checked (verify is on for
moves unless `--no-verify`), and only while the original is still exactly the file its copy read
(identity, size, modified and change time; after a resume, hashed again against the copy). `undo`
is for copies only: a move's way back is another move, and a replaced file is gone, so a run that
moved or whose plan could replace (its rule, or a file's own overwrite answer) is not undone here.

Everything at the destination is made by handle, never by a path again and never through a link: a
junction or symbolic link met there is `blocked`, a name a Windows path cannot hold (a reserved
device name like `CON`, a trailing dot or space) is `bad_name`, never "fixed up". Each file is copied
into a temporary file made new beside its target (its name written to the run's journal first),
with its alternate data streams (the Mark of the Web among them), extended attributes, attributes and
modified time as the window's copy carries them (compression and sparseness are not carried; a file
whose extended attributes or streams the destination cannot keep is noted `ea_not_copied` or
`streams_not_copied`, and in a move keeps its original), then renamed into place; a file that changes while it is read is
`changed_while_reading`. A kill at any moment leaves at most temporary files the journal names, and
the next `resume`, `discard` or `undo` removes them (only names exactly of that run's pattern; one no
journal line names is counted `temps_unlisted` and removed only when it was made in the run's own
time). `undo` removes only files the plan says were not there and that this run recorded making. Two runs never write into one folder at once
(`busy`). Files kept online only (OneDrive) are copied when the plan says `--download-online` (their
cloud client downloads each as it is read, as with the window's copy); otherwise they are left
(`online_only`). An encrypted (EFS) file is read as you can read it and written into a copy made
encrypted for you, as the window's copy does; where the destination cannot keep it encrypted it is
not copied (`encrypted`).

Shares and mapped drives work as this PC's disks do, to and from: `plan` takes a `\\server\share\...`
you type (as the window's destination box does) or a mapped drive, and `apply` opens the share's
root and does everything below it by handle, never through a link. Where the server gives no file
ids, folders and files there are proved by name, size and time instead. The only machines contacted
are the shares you name (network traffic to that server, with your sign-in); a share path read from
anywhere else, the verbatim `\\?\UNC\` form, `@SSL` and port forms and every device spelling are
refused before anything opens them. Links and junctions inside a source are listed and never
followed; a source or destination that is a link, or reached through one, is refused (`link`). A
destination that is not there yet is made by `apply`, folder by folder by handle below its nearest
folder that is there (that folder judged as a destination is; `undo` removes the folders it made
when they are empty). A destination inside a source, or inside VibeCopy's own folders, is refused;
Windows and Program Files are refused unless the shell is already elevated (then they are taken, as
the window takes them; it never elevates itself), and a Startup folder always (`system_folder`),
judged by the folders themselves (a junction or another spelling of the same folder included). An
elevated use leaves a small admin-only registry key, `HKLM\SOFTWARE\VibeCopy\CommandLine`: the
plans an elevated `plan` bound and the runs an elevated `apply` started (ids, hashes, keys and
times, pruned after 30 days; delete the key by hand if you like). A plan made without admin rights
never runs with them (`plan_unbound`: plan again from the elevated shell), and an elevated
`resume`, `discard` or `undo` takes only a run an elevated `apply` recorded there, its journal as
those elevated commands wrote it (`no_record`, `run_damaged`). So a program without admin rights
cannot steer an elevated copy by rewriting a saved plan or a run's files. A
copy into a source's own folder makes "(2)" copies beside it, as the window does. A destination that
holds VibeCopy's own folders (`C:\`, your profile folder) is fine: a row that would land in them is
skipped. The look stops at `--max` (110 s by default, up to 10 minutes; `start plan` up to a day),
after 200 000 items (`--items`, up to 5 000 000) or 256 folder levels: then the answer is
`partial`, exact for what it found, and the plan is not saved. `--exclude` patterns are matched
while each folder is listed, and an excluded folder is never looked into. More than 10 000 files
that would be replaced: the first 10 000 are listed (`--limit` lists more), every one is in the plan.
`apply` and `resume` stop between two files at `--max` (a file once begun is finished) (110 s by default, up to 10 minutes; under
`start`, up to a day): the run is then paused and `resume` carries on. File names are only ever row
paths, exact; the summary never names a file. The window's queue and the command line's runs are
two separate queues: neither sees, pauses or resumes the other's. The window's own start line
(`VibeCopy.exe --to <folder> <files>`, used by Send To) still queues and starts a job in the window
at once with the rule last picked there; scripts and agents use `plan` and `apply`. A window
started with Run as administrator while UAC is on is the exception: a request another start hands
it opens the New job dialog and waits for Start, one at a time (a `--to` request that comes
while a dialog is open is left out: the window says so, and it has to be sent again). Its saved
queue comes back paused. So nothing a program without admin rights could have left in the profile
runs there without a click. With UAC off, or as the built-in Administrator, every program of the
account has the same rights, and the window works as a normal one.

A background run (`start`) leaves the terminal's job when the job allows it, so it keeps running
after the terminal closes. `stop <run>` ends it, and a copy it stops waits paused for `resume`. With `--out <file> --overwrite`, the old file is
gone once the run starts.

The command line's shared plumbing (`cli_guard`, `cli_core` and `cli_runs`) is the
[`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every VibeWare app. Not every app uses every part of it.

A real run, trimmed where it says `...` (the scratch folder it ran in shown as `C:\Work`):

```text
> VibeCopy-cli.exe plan C:\Work\src\Photos --to C:\Work\dest --if-exists overwrite --verify
{
  "app": "vibecopy",
  "version": "0.8.0",
  "contract": 2,
  "elevated": false,
  "command": "plan",
  "ok": true,
  "result": {
    "summary": "Copying 6 files (8.1 KB) to C:\\Work\\dest would add 4 new, replace 2 (1 over a newer file). 198 GB free there: enough. Saved as plan 001795532966847-56004; it is ready.",
    "id": "001795532966847-56004",
    "file": "C:\\Users\\me\\AppData\\Local\\com.tedkj.vibecopy\\plans\\001795532966847-56004.json",
    "ready": true,
    "refusals": [],
    "sources": [ "C:\\Work\\src\\Photos" ],
    "dest": "C:\\Work\\dest",
    "verify": true,
    "if_exists": "overwrite",
    "counts": { "files": 6, "folders": 4, "bytes": 8302, "copy": 4, "replace": 2, "replace_over_newer": 1, ... },
    "bytes": { "to_write": 8302, "by_rename": 0, "replaced": 30, "online_only": 0 },
    "free_bytes": 213126512640,
    "enough_space": true,
    "walk": { "complete": true, "cut": null, "elapsed_ms": 7, "items": 11 },
    "items": [
      {
        "action": "replace",
        "kind": "file",
        "source": 0,
        "path": "Photos\\2026\\b.jpg",
        "size": 2000,
        "modified": "2025-01-01T00:00:00+01:00",
        "there_size": 20,
        "there_modified": "2026-06-01T00:00:00+02:00",
        "note": "there_newer"
      },
      ...
      { "action": "skip", "kind": "link", "source": 0, "path": "Photos\\jout", "note": "link" },
      { "action": "copy", "kind": "file", "source": 0, "path": "Photos\\2026\\new.jpg", "size": 300 },
      ...
    ],
    "items_total": 12,
    "more": false,
    "replace_cut": 0
  }
}
```

And an `apply` of a plan, trimmed the same way:

```text
> VibeCopy-cli.exe apply 001795601438367-40980 --limit 3
{
  "app": "vibecopy",
  ...
  "command": "apply",
  "ok": true,
  "result": {
    "summary": "3 files copied (2.9 KB), 1 folder made.",
    "run": "20261125-111038-2770",
    "plan": "001795601438367-40980",
    "state": "done",
    "mode": "copy",
    "verify": false,
    "dest": "C:\\Work\\dest",
    "dest_made": 0,
    "counts": { "rows": 5, "done": 5, "copied": 3, "replaced": 0, "made": 1, "merged": 1, "renamed": 0, "moved": 0, "source_kept": 0, "skipped": 0, "not_done": 0, "changed": 0, "left": 0 },
    "bytes": { "written": 3005, "to_write": 3005 },
    "temps_removed": 0,
    "temps_left": 0,
    "temps_unlisted": 0,
    "items": [
      { "path": "Photos", "action": "merge", "kind": "folder", "result": "done" },
      { "path": "Photos\\2026", "action": "make", "kind": "folder", "result": "done" },
      { "path": "Photos\\2026\\a.jpg", "action": "copy", "kind": "file", "result": "done" }
    ],
    "items_total": 5,
    "more": true,
    "undo": "20261125-111038-2770",
    "undo_why": null
  }
}
```

## What it touches on your PC

- Its settings in `%APPDATA%\com.tedkj.vibecopy` and the queue (while anything in it is
  unfinished) in `%LOCALAPPDATA%\com.tedkj.vibecopy`; the command line's plans in `plans` there,
  its copy runs (each run's record and journal, kept 90 days after it ends) in `copies`, and its
  background runs' files in `runs`.
- **Portable:** run from a USB stick (or with a file named `portable` next to the exe) it keeps
  all of that in `VibeCopy-data` beside the exe instead, and writes nothing to the PC's profile or
  registry, except the elevated command line's admin-only key below. A copy on the drive that
  holds Windows or your AppData folder is never taken for a stick, whatever kind of disk it is:
  there only a file named `portable` makes it portable. A path on the stick itself
  (a queued job's sources, destination and parts, a recent destination) is remembered without its
  drive letter, so the queue still finds it when the stick gets another letter. A queue paused on
  one PC and resumed on another means that PC's drives and folders for everything off the stick,
  by the same paths: a file that is not there fails and says so, a drive that is not there stops
  the copy, a destination folder that is missing is made, and a file of the same name is copied or
  moved as it is on that PC. So read the offered copy's paths before you resume it on another PC.
  A portable
  copy runs beside an installed one, each with its own window and queue. It has no Send to entry
  (only the installer adds one). What stays on the PC: what Windows records of every program run
  (Prefetch, recent-programs lists) and the short-lived note Restart Manager leaves when VibeCopy
  asks who holds a file. On a stick that cannot be written, the settings it finds there are used,
  changes last until VibeCopy closes, and copies run but no queue is kept.
- What you copy with the command line: only at the destination a plan names, only what that plan
  says (and with `--move`, the originals it checked).
- The installer adds a Start menu shortcut and a VibeCopy entry in Explorer's Send to menu.
  Uninstalling removes the app, its command line, the uninstaller, the licence files, both
  shortcuts and the install folder when nothing else is left in it. Your settings in
  `%APPDATA%\com.tedkj.vibecopy` and everything in `%LOCALAPPDATA%\com.tedkj.vibecopy` (the queue,
  the command line's plans, copy runs and background runs) stay, so a reinstall finds them. A
  `VibeCopy-data` folder beside the exe stays too, and the uninstaller says where it is. Delete
  those folders yourself to remove everything.
- An entry under Installed apps, in this user's part of the registry
  (`HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\VibeCopy`), which uninstalling removes.
- Only when the command line runs in a shell started as administrator: a small admin-only key,
  `HKLM\SOFTWARE\VibeCopy\CommandLine` (see above). The uninstaller runs without admin rights and
  cannot remove it; an administrator can, with `reg delete "HKLM\SOFTWARE\VibeCopy" /f`. A portable
  copy writes it too, on the PC where the elevated command ran, so a plan made elevated on one PC
  cannot be applied on another: plan again there.

## Privacy

VibeCopy sends nothing. The one exception is About's "Check this install", and only when you
press it: it fetches the signed list of published releases from getvibeware.com to check that
your files match the release.

The check of the files' signatures stays offline, so it does not ask whether the signing
certificate was revoked. It compares each file with the signed release list instead. An old copy
of that list can hide that a newer version exists. It cannot make a changed file pass.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibecopy/releases), or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeCopy.exe, VibeCopy-cli.exe and the uninstaller are code signed by "Open Source
Developer Ted Kenneth Johansen" (the certificate's name) (right-click › Properties › Digital Signatures). You can also compare the
installer's SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibeCopy_0.8.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

There is a portable copy too, `VibeCopy_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it to a folder of your own
and start `VibeCopy.exe`; it keeps what it saves in `VibeCopy-data` next to the exe. Its SHA-256 is in
`SHA256SUMS.txt` as well.

## Building from source

You need Rust on Windows (the MSVC target). `rust-toolchain.toml` pins Rust 1.99.1, and rustup
picks it up by itself.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibecopy.exe`, its command line at
`target\release\vibecopy-cli.exe`.

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published.

`cargo audit` reports 0 vulnerabilities, and a handful of "unmaintained" notices for crates that
the UI toolkit (Slint) pulls in. Those have no fixed version upstream yet.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibeCopy_<version>_x64-setup.exe`, and the portable zip beside it. It
needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

`vendor/` holds no patched crate any more: Slint 1.19.1 has the repaint fix the old copy of
`i-slint-core` carried; `vendor/README.md` says more.

## License

[AGPL-3.0](LICENSE) (AGPL-3.0-only). Use it, change it, share it. If you hand out a changed
version, or run one as a service for other people, you share your changes under the same license.
Slint is used under its GPLv3 option.

Made in Norway by Ted K. Johansen.
