# Disk Analyzer

A free, open-source disk usage analyzer for macOS — a single-file Python app that combines the most useful features of DaisyDisk, GrandPerspective, CleanMyMac, and Gemini 2 into one tool. No subscriptions, no telemetry, no auto-deletes.

## Features

- **Squarified treemap visualization** — every file/folder sized proportional to bytes used. Drill down by clicking, jump back via clickable breadcrumb path bar, navigate with `Backspace` / `Esc`.
- **Live filter & highlight** — type in the sidebar filter to highlight matching rectangles in the treemap and filter the largest-items list.
- **Category coloring** — switch between rainbow and category mode (system / user / junk / apps).
- **App Uninstaller** — reads each app's `Info.plist` and `codesign` entitlements to find scattered Library remnants (Containers, Group Containers, Caches, Preferences, etc.). Group Containers shared with other vendor apps are flagged ⚠ and default-unchecked.
- **Orphan Remnants Finder** — scans `~/Library` for entries that don't match any installed app. Vendor-aware matching using bundle IDs, claimed Group Containers, and team IDs avoids false positives for shared vendor data.
- **Login Items & Background Services** — lists every Login Item, LaunchAgent, and LaunchDaemon. Detects orphan agents whose Program path no longer exists.
- **Find Duplicates** — content-hash based exact duplicate detection (size-grouped first, then BLAKE2 hash). Ranks groups by reclaimable space.
- **Large & Old Files report** — live filterable by size + modification age. Presets for "Big & Old", "Stale Downloads", "Old archives", "Big media files".
- **Junk Report** — known patterns: caches, `node_modules`, Xcode DerivedData, `__pycache__`, browser caches, iOS device backups, etc.
- **APFS Snapshots & Disk Space** — lists Time Machine local snapshots (often hide tens of GB invisibly), shows disk stats, deletes selected or all with `tmutil`.
- **Move-to-Trash with mandatory review dialog** — every deletion shows a checklist of files first; uses macOS Trash via Finder, never `rm`. All actions reversible.

## Install

Requires Python 3.12+ with `tkinter`. On macOS:

```bash
brew install python@3.12
```

(System Python's `tkinter` may be linked against a newer macOS SDK and crash; Homebrew's Python 3.12 works reliably.)

Clone and run:

```bash
git clone https://github.com/Josh-Buck/disk-analyzer.git
cd disk-analyzer
python3.12 disk_analyzer.py
```

## Build a `.app` launcher

A double-clickable Mac app bundle:

```bash
APP=~/Desktop/DiskAnalyzer.app
mkdir -p "$APP/Contents/MacOS"
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>DiskAnalyzer</string>
  <key>CFBundleIdentifier</key><string>local.diskanalyzer</string>
  <key>CFBundleVersion</key><string>1.0</string>
  <key>CFBundleExecutable</key><string>DiskAnalyzer</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
cat > "$APP/Contents/MacOS/DiskAnalyzer" <<SH
#!/bin/bash
exec /opt/homebrew/bin/python3.12 $(pwd)/disk_analyzer.py
SH
chmod +x "$APP/Contents/MacOS/DiskAnalyzer"
```

Then double-click `~/Desktop/DiskAnalyzer.app`.

## Safety

- Nothing is deleted without an explicit confirmation dialog showing every file.
- All deletions go to the macOS Trash (recoverable from Finder until you empty it). The code never calls `rm`.
- Symlinks aren't followed during scan, so trashing won't accidentally hop into another tree.
- Group Containers and other potentially-shared data default to unchecked in the App Uninstaller.

## Tech

- Python 3.12, tkinter, plistlib (standard library only — no pip installs)
- Squarified treemap algorithm (Bruls, Huijsen, van Wijk)
- macOS-specific integrations: `tmutil`, `osascript`, `codesign`, `launchctl`, Finder
- ~2,500 LOC, single file
