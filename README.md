# VibeCopy

Copies and moves that finish: a queue you can pause and resume, with every file checked if you
like.

Drop files on the window, paste files you copied in Explorer, or send them from Explorer's
Send to menu, then pick where they go. Each job waits in a queue and you can pause it, even in the
middle of a big file, and pick it up later, after a restart too. A file that's already there gets
a sensible answer: ask, skip, overwrite, overwrite if older, or keep both. A file that fails gets a
plain reason, and the rest of the job carries on; Retry failed tries those again at the end.

Every copy is written under a temporary name first and renamed into place once it is complete,
so a crash never leaves half a file under the real name and a failed overwrite keeps the old file.
Each copy's size and modified time are compared with its original. Turn on Verify and every copy
is also read back from the drive and compared with its original (SHA-256). A move deletes an
original only once its copy is in place and checked.

It is written in Rust with a native Slint interface, with no browser engine inside, and uses
about 7 MB of memory when idle.

## What it does and doesn't do

- Copies and moves files and folders between local drives, USB sticks and network shares you
  can already open in Explorer. A move on the same drive is a rename.
- Runs one job at a time per destination drive (two copies onto one disk only fight each other),
  and jobs to different drives side by side.
- Shows the overall progress on its taskbar button.
- Can be started from the command line: `VibeCopy.exe --to <destination> <files or folders...>`
  queues the job in the window and starts it at once, with the conflict rule you last picked.
- Has a command line for scripts and AI agents, `VibeCopy-cli.exe`, that previews a copy and
  reads the queue but copies nothing (see below).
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
| `plan <source>... --to <folder> [--if-exists ask\|skip\|keep-both\|overwrite\|overwrite-older] [--verify] [--exclude <pattern>]... [--limit N] [--max <time>]` | What copying would do, without copying anything: each file and folder as a row (new, replace, keep both, skip, ask, blocked, unreadable), the files that would replace one already there first, how much would be written and whether it fits. The plan is saved under an id in VibeCopy's own data folder for a later version's `apply` |
| `queue [--limit N]` | The window's unfinished jobs, read only from its queue file |
| `help`, `version` | Every command, option, default, example and result field; the app, its version, the contract version (2) and `elevated` |

It only looks. It never copies, moves, deletes or makes anything, not even the destination folder
(copying, moving, pausing and resuming are in the window for now); `plan` writes only its own plan
file (`plans\<id>.json` in `%LOCALAPPDATA%\com.tedkj.vibecopy`, removed after 30 days), and `queue`
reads the window's queue without repairing, renaming or locking it. A file already at the
destination is never decided for you: with `--if-exists ask` (the default) the plan says it is not
`ready` until you pick a rule.

It contacts no other machine itself. A source or destination on a mapped network drive, or on a
share whose server has a drive letter mapped to it, is read as any folder is (network traffic to
that server only); any other `\\server\share` path is refused before anything opens it
(`unknown_server`), and so is every device spelling. Links and junctions inside a source are listed
and never followed; a source or destination that is a link, or reached through one, is refused
(`link`). A destination inside a source, the same folder as a source's own folder, or inside
Windows, Program Files, a Startup folder or VibeCopy's own folders is refused, judged by the
folders themselves (a junction or another spelling of the same folder included). A destination that
holds VibeCopy's own folders (`C:\`, your profile folder) is fine: a row that would land in them is
skipped. Files kept online
only (OneDrive) are listed but never opened; a folder kept online only is not looked into. The look
stops at `--max` (110 s by default), after 200 000 items or 256 folder levels: then the answer is
`partial`, exact for what it found, and the plan is not saved. `--exclude` patterns are matched while
each folder is listed, under that same limit, and an excluded folder is never looked into. More than
10 000 files that would be replaced: the first 10 000 are listed and the plan is not ready. The plan
file goes only into VibeCopy's own `plans` folder, opened as itself: if that folder (or the data
folder) is a link, nothing is saved. Alternate data streams travel with a copy but are not counted in
the sizes (`streams_not_counted`). File names are only ever row paths, exact; the summary never names
a file.

A real run, trimmed where it says `...` (the scratch folder it ran in shown as `C:\Work`):

```text
> VibeCopy-cli.exe plan C:\Work\src\Photos --to C:\Work\dest --if-exists overwrite --verify
{
  "app": "vibecopy",
  "version": "0.1.0-preview",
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
    "bytes": { "to_write": 8302, "replaced": 30, "online_only": 0 },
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

## What it touches on your PC

- Its settings in `%APPDATA%\com.tedkj.vibecopy` and the queue (while anything in it is
  unfinished) in `%LOCALAPPDATA%\com.tedkj.vibecopy`; the command line's plans in `plans` there.
- The installer adds a Start menu shortcut and a VibeCopy entry in Explorer's Send to menu.
  Uninstalling removes the app, its command line and both shortcuts; your settings stay, so a reinstall finds them.

## Privacy

VibeCopy sends nothing. The one exception is About's "Check this install", and only when you
press it: it fetches the signed list of published releases from getvibeware.com to check that
your files match the release.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibecopy/releases), or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeCopy.exe, VibeCopy-cli.exe and the uninstaller are code signed by "Open Source
Developer Ted Kenneth Johansen" (the certificate's name) (right-click › Properties › Digital Signatures). You can also compare the
installer's SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibeCopy_0.1.0-preview_x64-setup.exe
```

## Building from source

You need a current stable Rust toolchain on Windows (the MSVC target).

```sh
cargo build --release --locked
```

The app is then at `target\release\vibecopy.exe`, its command line at
`target\release\vibecopy-cli.exe`.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibeCopy_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

`vendor/` holds Slint's `i-slint-core` 1.18.1 with one small repaint fix; `vendor/README.md` says
what changed and why.

## License

[AGPL-3.0](LICENSE) (AGPL-3.0-only). Use it, change it, share it. If you hand out a changed
version, or run one as a service for other people, you share your changes under the same license.
Slint is used under its GPLv3 option.

Made in Norway by Ted K. Johansen.
