# SysSweeper

Modular Linux cache and system-cleanup utility with a Qt 6 interface and a
command-line interface. SysSweeper uses C++23 and is licensed under GNU GPLv3.

```text
SysSweeper/
|-- CMakeLists.txt
|-- CHANGELOG.md
|-- packaging/      # desktop entry
|-- include/
|   |-- core/       # module contract, scanning support, safety, trash, reporting, engine
|   `-- modules/    # package, Flatpak, Steam, journal, Btrfs, JSON rules, deep scans
|-- rules/          # bundled app-cache definitions (JSON)
|-- src/
|   |-- core/
|   |-- modules/
|   |-- main.cpp
|   `-- syssweep.png
|-- tests/          # unit, engine and offscreen GUI tests
`-- ui/
    |-- CLI.cpp
    |-- GUI.cpp, MainWindow.cpp, Theme.cpp   # Qt 6; omitted in headless builds
    `-- resources.qrc, icons/
```

## Build

Requires CMake 3.28+ and a C++23 compiler with a matching standard library
(`<print>`, `std::expected`, `std::jthread`): GCC 14 or newer is what the code
is built and tested with. CMake fetches CLI11 and nlohmann/json if they are not
installed. Qt 6 Widgets and Concurrent (6.4 or newer) are required only with the
GUI enabled.

```sh
cmake -S . -B build -DBUILD_GUI=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

Headless/server build:

```sh
cmake -S . -B build-headless -DBUILD_GUI=OFF
cmake --build build-headless
```

## Linux releases

Push a semantic tag to build AppImage, DEB, RPM and Arch Linux packages:

```sh
git tag v0.3.0
git push origin v0.3.0
```

The GitHub Actions workflow publishes the packages as assets on the matching
GitHub release. See [packaging/README.md](packaging/README.md) for direct
installation and how to register the packages with apt, pacman, DNF/COPR and
other distribution repositories.

The GUI tests run Qt's `offscreen` platform, so they work without a display.
Set `SYSSWEEPER_SCREENSHOT_DIR=/some/dir` to have them save screenshots (the
ones in `docs/screenshots/` were made that way).

## Use

With no arguments, a graphical session opens the Qt interface when built with
`BUILD_GUI=ON`; without a display it scans in CLI mode. Passing any argument
always stays in CLI mode.

### Graphical interface

1. **What to scan** (left): tick the sources. *Scan size* decides how many files
   each deep scan may look at (Quick, Standard, Large, Exhaustive) and *Large
   files* is the size from which a file is reported.
2. Press **Scan**. Nothing is changed by scanning. The **Activity** log fills in
   live while the scan runs, the status bar shows how many files and bytes have
   been looked at, and **Stop** ends the scan early and keeps what was found.
3. **Findings** lists what can be cleaned with its size, risk (*Safe* or
   *Caution*) and what happens on cleaning (*Trash* or *Delete*). Tick items
   individually, tick a whole source, or use **Select all**, **Select none**
   and **Safe only**. Safe findings are ticked for you (except whole folders
   found by a deep scan, which you pick yourself); caution findings never are.
4. The bottom bar always shows how many bytes are selected and how much goes to
   the Trash versus being deleted permanently. **Clean N items** asks for
   confirmation, then cleans only the ticked items. System-owned items are
   cleaned through `pkexec` after you enter your administrator password.
5. The log records the sizes of everything scanned, found, selected and cleaned.
   Items moved to the Trash only free disk space once the Trash is emptied; the
   log says so.

### Command line

```sh
syssweeper --list-modules
syssweeper --scan
syssweeper --scan --deep --scale large --min-size 200
syssweeper --scan --deep --mounted --scale exhaustive
syssweeper --scan --json
syssweeper --clean --dry-run --module rules
syssweeper --clean --module rules -v
syssweeper --clean --include-caution --module pacman-cache
```

| Option | Meaning |
| --- | --- |
| `--scan` / `--clean` | Look (default, changes nothing) / clean the pre-selected findings |
| `--dry-run` | Show what `--clean` would do. It never asks for administrator rights |
| `--include-caution` | Also clean caution-level findings |
| `--deep` | Add the deep scans of your home folder and the system |
| `--scale quick\|standard\|large\|exhaustive` | How much a deep scan covers (default `standard`) |
| `--max-entries N` | Per-walk entry limit, `0` for none; overrides `--scale` |
| `--min-size MiB` | Report files at least this big (default 250) |
| `--mounted` | Include drives under `/mnt`, `/media`, `/run/media` (implies `--deep`) |
| `--module NAME` | Only this module (repeatable); see `--list-modules` |
| `--json` | Machine-readable output |
| `-v`, `--all` | Show every log line and cleaned item / every row including folder sizes |

Progress is logged to stderr while scanning, and a summary shows how much was
looked at, what can be cleaned (safe and caution separately, in bytes) and what
the pre-selection would remove. Cleaning prints the bytes handled and whether
they went to the Trash or were deleted permanently.

Cleanup is preview-only unless `--clean` is supplied. Caution findings are
excluded unless `--include-caution` is explicit; the GUI leaves them unticked.
User files are moved to the FreeDesktop Trash (`$XDG_DATA_HOME/Trash`).
Root-owned modules run through `pkexec`; the GUI and CLI themselves stay
unprivileged, and the privileged helper repeats the scan as root and only
touches paths its own scan reports.

### Deep scans

Deep scans cover developer and application caches (never `~/.cargo` or
`~/.gradle` as a whole: only their caches), the folders inside `~/.cache`, the
Trash, large files and old archives/installers/logs in your normal folders,
`node_modules`, Python virtual environments and Rust `target` folders, data of
apps that no longer seem to be installed, broken links under `~/.local`, and
for the system: old files in `/tmp` and `/var/tmp`, crash dumps, rotated logs
and broken links in `/usr/local`.

- Hidden folders in your home directory belong to applications: they count
  towards sizes, but their files are never offered. Credential folders
  (`~/.ssh`, `~/.gnupg`, `~/.password-store`, ...) are never offered and the
  safety guard refuses to delete anything inside them.
- A file is reported when it is large, or when it is an archive, installer or log
  of a useful size that nobody touched for 90 days. Age alone never makes a
  small file a finding.
- Trash contents are listed as the top-level items a file manager shows, and
  are the only thing SysSweeper deletes permanently in your home folder.
- Each walk stays on one filesystem, never follows symlinks, and counts hard
  links once. When a walk reaches its limit the scan says so, so a total is
  never silently incomplete. `--scale` presets: quick 300,000 entries,
  standard 2,000,000, large 10,000,000, exhaustive unlimited.

### Rules

Rules are JSON documents with a `rules` array. Each rule has a `name`, one
absolute `path` (supports `${HOME}`, `$HOME` and `~/`), optional `risk`
(`safe` or `caution`), and optional `description`. User rules in
`~/.config/syssweeper/rules/` are searched before bundled rules; installed rules
are loaded from `/usr/share/syssweeper/rules/`. A malformed rule is skipped
without hiding the others, and a target listed twice is offered once.

## Note

SysSweeper is in an early stage. Start with `--dry-run` or a plain scan, read
the findings, and keep in mind that anything marked *Delete* cannot be undone.
