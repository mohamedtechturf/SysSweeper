# SysSweeper

Modular Linux cache and system-cleanup utility. SysSweeper uses C++26 and is
licensed under GNU GPLv3.

```text
SysSweeper/
|-- CMakeLists.txt
|-- packaging/      # desktop entry
|-- include/
|   |-- core/       # module contract, probing, safety, trash, orchestration
|   `-- modules/    # package, Flatpak, Steam, journal, Btrfs, and JSON rules
|-- rules/          # external app-cache definitions
|-- src/
|   |-- core/
|   |-- modules/
|   |-- main.cpp
|   `-- syssweep.png
`-- ui/
	|-- CLI.cpp
	|-- GUI.cpp     # Qt 6; omitted in headless builds
	`-- resources.qrc
```

## Build

Requires a C++26 compiler and CMake 3.28+. CMake fetches CLI11 and nlohmann/json
if they are not installed. Qt 6 Widgets and Concurrent are required only with
the GUI enabled.

```sh
cmake -S . -B build -DBUILD_GUI=ON
cmake --build build
```

Headless/server build:

```sh
cmake -S . -B build-headless -DBUILD_GUI=OFF
cmake --build build-headless
```

## Use

With no arguments, a graphical session opens the Qt interface when built with
`BUILD_GUI=ON`; without a display it scans in CLI mode. Passing any argument
always stays in CLI mode.

The GUI starts with scan-source selection. Choose sources and run **Preview**
to populate the findings tree and activity log. Safe findings are checked by
default; caution findings require an explicit check. **Clean** acts only on
checked findings, asks for confirmation, and sends only those exact paths to
`pkexec` for system-owned targets. The bundled `src/syssweep.png` is used for
the window/taskbar icon and installed desktop entry.

```sh
syssweeper --scan --json
syssweeper --scan --deep --min-size 200
syssweeper --scan --deep --mounted --min-size 200
syssweeper --clean --dry-run --module rules
syssweeper --clean --module rules
syssweeper --clean --include-caution --module pacman-cache
```

Cleanup is preview-only unless `--clean` is supplied. Caution findings are
excluded unless `--include-caution` is explicit; the GUI leaves them unchecked.
User files are moved to FreeDesktop Trash. Root-owned modules are invoked
through `pkexec` and the GUI/CLI themselves remain unprivileged.

Deep mode analyzes developer caches, stale/large home files, old virtualenvs
and `node_modules`, likely orphan application data, temporary files, crash
dumps, rotated logs, and broken local symlinks. `--min-size` is in MiB and
defaults to 250. `--mounted` opts into detected secondary user drives; home
walks never descend across a filesystem-device boundary. Mounted-drive Trash
payloads are caution findings and are permanently purged only when explicitly
selected.

Rules are JSON documents with a `rules` array. Each rule has a `name`, one
absolute `path` (supports `${HOME}` and `~/`), optional `risk` (`safe` or
`caution`), and optional `description`. User rules in
`~/.config/syssweeper/rules/` are searched before bundled rules; installed rules
are loaded from `/usr/share/syssweeper/rules/`.

# NOTE:

SysSweeper is in it's very early stages, it's not recommended to use it as a daily cleaner.
