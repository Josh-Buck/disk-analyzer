#!/usr/bin/env python3
"""Disk usage analyzer with treemap, deletability filter, duplicate finder."""
import hashlib
import os
import plistlib
import re
import subprocess
import sys
import threading
import tkinter as tk
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from tkinter import filedialog, messagebox, ttk
from typing import Optional

EXCLUDED_DIRS = {"/System/Volumes/Data", "/private/var/vm", "/dev", "/Volumes"}
SIZE_UNITS = ["B", "KB", "MB", "GB", "TB", "PB"]

CAT_SYSTEM = "system"
CAT_USER = "user"
CAT_JUNK = "junk"
CAT_APP = "app"

CAT_COLOR = {
    CAT_SYSTEM: "#C44",   # red — locked / don't touch
    CAT_USER:   "#48A",   # blue — your data
    CAT_JUNK:   "#4A6",   # green — likely safe to remove
    CAT_APP:    "#A6A",   # purple — installed apps
}
CAT_LABEL = {
    CAT_SYSTEM: "System / locked",
    CAT_USER:   "User data",
    CAT_JUNK:   "Likely safe (junk)",
    CAT_APP:    "Installed apps",
}

SYSTEM_PREFIXES = ("/System", "/usr", "/bin", "/sbin", "/private/var/db",
                   "/private/var/folders", "/Library/Apple")
JUNK_RULES = [
    ("Caches",            lambda p: "/Library/Caches/" in p or "/.cache/" in p),
    ("Trash",             lambda p: p.startswith(os.path.expanduser("~/.Trash"))
                                  or "/.Trash/" in p),
    ("Xcode DerivedData", lambda p: "/Library/Developer/Xcode/DerivedData" in p),
    ("Xcode Archives",    lambda p: "/Library/Developer/Xcode/Archives" in p),
    ("Old iOS Sims",      lambda p: "/Library/Developer/CoreSimulator/Caches" in p),
    ("node_modules",      lambda p: "/node_modules/" in p or p.endswith("/node_modules")),
    ("Python __pycache__",lambda p: "/__pycache__/" in p or p.endswith("/__pycache__")),
    (".pyc files",        lambda p: p.endswith(".pyc")),
    (".DS_Store",         lambda p: p.endswith("/.DS_Store")),
    ("Logs",              lambda p: "/Library/Logs/" in p or p.endswith(".log")),
    ("iOS device backups",lambda p: "/MobileSync/Backup/" in p),
    ("Old iOS Updates",   lambda p: "/iOS Files/" in p),
    ("Brew cache",        lambda p: "/Library/Caches/Homebrew" in p),
    ("pip cache",         lambda p: "/Library/Caches/pip" in p or "/.cache/pip" in p),
    ("npm cache",         lambda p: "/.npm/_cacache" in p or "/.npm/" in p),
    ("Build artifacts",   lambda p: any(s in p for s in
                                        ("/build/", "/dist/", "/.next/", "/target/",
                                         "/out/", "/.gradle/", "/.cargo/registry"))),
    ("Old downloads",     lambda p: False),  # placeholder; not enabled by default
]


def classify(path: str) -> str:
    for label, fn in JUNK_RULES:
        if fn(path):
            return CAT_JUNK
    if path.startswith(SYSTEM_PREFIXES):
        return CAT_SYSTEM
    if path.startswith("/Applications") or path.startswith(os.path.expanduser("~/Applications")):
        return CAT_APP
    if path.startswith(os.path.expanduser("~")):
        return CAT_USER
    return CAT_SYSTEM


def junk_label(path: str) -> Optional[str]:
    for label, fn in JUNK_RULES:
        if fn(path):
            return label
    return None


def human_size(n: float) -> str:
    i = 0
    while n >= 1024 and i < len(SIZE_UNITS) - 1:
        n /= 1024.0
        i += 1
    return f"{n:.1f} {SIZE_UNITS[i]}" if i else f"{int(n)} B"


@dataclass
class Node:
    path: str
    name: str
    size: int = 0
    is_dir: bool = False
    category: str = CAT_USER
    mtime: float = 0.0
    atime: float = 0.0
    children: list = field(default_factory=list)
    parent: Optional["Node"] = None


def scan(path: str, progress_cb=None, cancel_flag=None) -> Node:
    root = Node(path=path, name=os.path.basename(path) or path, is_dir=True,
                category=classify(path))
    counter = [0]

    def walk(node: Node):
        if cancel_flag and cancel_flag[0]:
            return 0
        total = 0
        try:
            with os.scandir(node.path) as it:
                entries = list(it)
        except (PermissionError, OSError):
            return 0
        for entry in entries:
            if cancel_flag and cancel_flag[0]:
                return total
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.path in EXCLUDED_DIRS:
                        continue
                    child = Node(path=entry.path, name=entry.name, is_dir=True,
                                 category=classify(entry.path), parent=node)
                    child.size = walk(child)
                    if child.size > 0:
                        node.children.append(child)
                    total += child.size
                else:
                    st = entry.stat(follow_symlinks=False)
                    child = Node(path=entry.path, name=entry.name,
                                 size=st.st_size,
                                 mtime=st.st_mtime, atime=st.st_atime,
                                 category=classify(entry.path), parent=node)
                    node.children.append(child)
                    total += st.st_size
                    counter[0] += 1
                    if progress_cb and counter[0] % 1000 == 0:
                        progress_cb(counter[0], node.path)
            except (PermissionError, OSError, FileNotFoundError):
                continue
        node.children.sort(key=lambda c: c.size, reverse=True)
        return total

    root.size = walk(root)
    return root


def all_files(node: Node, acc=None):
    if acc is None:
        acc = []
    for c in node.children:
        if c.is_dir:
            all_files(c, acc)
        else:
            acc.append(c)
    return acc


def squarify(items, x, y, w, h):
    rects = []

    def layout(items, x, y, w, h):
        if not items:
            return
        total = sum(s for s, _ in items)
        if total <= 0 or w <= 0 or h <= 0:
            return
        if len(items) == 1:
            rects.append((x, y, w, h, items[0][1]))
            return

        def worst_ratio(row, length):
            s = sum(r[0] for r in row)
            if s == 0 or length == 0:
                return float("inf")
            mx = max(r[0] for r in row)
            mn = min(r[0] for r in row)
            return max((length * length * mx) / (s * s),
                       (s * s) / (length * length * mn))

        length = min(w, h)
        row = []
        i = 0
        while i < len(items):
            new_row = row + [items[i]]
            if not row or worst_ratio(new_row, length) <= worst_ratio(row, length):
                row = new_row
                i += 1
            else:
                break
        row_total = sum(r[0] for r in row)
        if w <= h:
            row_h = (row_total / total) * h
            cx = x
            for s, item in row:
                rw = (s / row_total) * w if row_total else 0
                rects.append((cx, y, rw, row_h, item))
                cx += rw
            layout(items[len(row):], x, y + row_h, w, h - row_h)
        else:
            row_w = (row_total / total) * w
            cy = y
            for s, item in row:
                rh = (s / row_total) * h if row_total else 0
                rects.append((x, cy, row_w, rh, item))
                cy += rh
            layout(items[len(row):], x + row_w, y, w - row_w, h)

    layout(items, x, y, w, h)
    return rects


PALETTE = ["#4E79A7", "#F28E2B", "#E15759", "#76B7B2", "#59A14F",
           "#EDC948", "#B07AA1", "#FF9DA7", "#9C755F", "#BAB0AC"]


def move_to_trash(paths):
    """Send files to macOS Trash via Finder. Recoverable. Returns (ok, errors)."""
    if not paths:
        return 0, []
    script = '''on run argv
    set theList to {}
    repeat with p in argv
        set end of theList to (POSIX file (contents of p))
    end repeat
    tell application "Finder" to delete theList
end run'''
    try:
        result = subprocess.run(
            ["osascript", "-e", script, "--"] + paths,
            capture_output=True, text=True, timeout=120,
        )
        if result.returncode != 0:
            return 0, [result.stderr.strip() or "osascript failed"]
        return len(paths), []
    except Exception as e:
        return 0, [str(e)]


def reveal_in_finder(path):
    subprocess.run(["open", "-R", path])


# ---------- App uninstaller helpers ----------

APP_DIRS = ("/Applications", os.path.expanduser("~/Applications"))


def _path_size(path: str) -> int:
    """Total bytes used by a file or directory tree."""
    try:
        st = os.lstat(path)
    except OSError:
        return 0
    if not os.path.isdir(path) or os.path.islink(path):
        return st.st_size
    total = 0
    for root, dirs, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def find_installed_apps():
    """Return list of dicts describing third-party apps in standard locations."""
    apps = []
    seen = set()
    for d in APP_DIRS:
        if not os.path.isdir(d):
            continue
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for entry in entries:
            if not entry.name.endswith(".app") or entry.path in seen:
                continue
            seen.add(entry.path)
            info_path = os.path.join(entry.path, "Contents", "Info.plist")
            try:
                with open(info_path, "rb") as f:
                    info = plistlib.load(f)
            except (OSError, plistlib.InvalidFileException, ValueError):
                continue
            bundle_id = info.get("CFBundleIdentifier", "")
            if not bundle_id:
                continue
            display = (info.get("CFBundleDisplayName")
                       or info.get("CFBundleName")
                       or entry.name[:-4])
            apps.append({
                "path": entry.path,
                "name": entry.name[:-4],
                "display": display,
                "bundle_id": bundle_id,
                "exec_name": info.get("CFBundleExecutable", ""),
                "version": info.get("CFBundleShortVersionString", "") or
                           info.get("CFBundleVersion", ""),
                "is_system": bundle_id.startswith("com.apple."),
                "size": 0,  # filled in below
            })
    # Compute sizes in parallel
    with ThreadPoolExecutor(max_workers=8) as ex:
        sizes = list(ex.map(lambda a: _path_size(a["path"]), apps))
    for a, sz in zip(apps, sizes):
        a["size"] = sz
    apps.sort(key=lambda a: a["size"], reverse=True)
    return apps


def find_app_remnants(app):
    """Return list of (category, path, size, is_shared) for related files."""
    home = os.path.expanduser("~")
    bid = app["bundle_id"]
    display = app["display"]
    name = app["name"]

    candidates = [
        ("App Data",            f"{home}/Library/Application Support/{bid}",     False),
        ("App Data",            f"{home}/Library/Application Support/{display}", False),
        ("App Data",            f"{home}/Library/Application Support/{name}",    False),
        ("Caches",              f"{home}/Library/Caches/{bid}",                  False),
        ("Caches",              f"{home}/Library/Caches/{display}",              False),
        ("Caches",              f"{home}/Library/Caches/{name}",                 False),
        ("Preferences",         f"{home}/Library/Preferences/{bid}.plist",       False),
        ("Preferences",         f"{home}/Library/Preferences/{bid}.LSSharedFileList.plist", False),
        ("Saved State",         f"{home}/Library/Saved Application State/{bid}.savedState", False),
        ("WebKit",              f"{home}/Library/WebKit/{bid}",                  False),
        ("Cookies",             f"{home}/Library/Cookies/{bid}.binarycookies",   False),
        ("HTTP Storage",        f"{home}/Library/HTTPStorages/{bid}",            False),
        ("HTTP Storage",        f"{home}/Library/HTTPStorages/{bid}.binarycookies", False),
        ("Logs",                f"{home}/Library/Logs/{display}",                False),
        ("Logs",                f"{home}/Library/Logs/{bid}",                    False),
        ("Login Items",         f"{home}/Library/LaunchAgents/{bid}.plist",      False),
        ("System App Data",     f"/Library/Application Support/{display}",       False),
        ("System App Data",     f"/Library/Application Support/{name}",          False),
        ("System Caches",       f"/Library/Caches/{bid}",                        False),
        ("System Preferences",  f"/Library/Preferences/{bid}.plist",             False),
        ("System Launch Agents", f"/Library/LaunchAgents/{bid}.plist",           False),
        ("System Launch Daemons",f"/Library/LaunchDaemons/{bid}.plist",          False),
        ("Privileged Helper",   f"/Library/PrivilegedHelperTools/{bid}",         False),
        ("Privileged Helper",   f"/Library/PrivilegedHelperTools/{bid}.helper",  False),
    ]

    # Containers: bundle_id exact or with trailing component
    cont_dir = f"{home}/Library/Containers"
    if os.path.isdir(cont_dir):
        try:
            for entry in os.scandir(cont_dir):
                if entry.name == bid or entry.name.startswith(bid + "."):
                    candidates.append(("Containers", entry.path, False))
        except OSError:
            pass

    # Group Containers: exact, "group.<bid>", or matches a parent prefix.
    # Treat as shared (default unchecked) since other apps may use them.
    gc_dir = f"{home}/Library/Group Containers"
    if os.path.isdir(gc_dir):
        parts = bid.split(".")
        prefixes = ['.'.join(parts[:i]) for i in range(2, len(parts) + 1)]
        try:
            for entry in os.scandir(gc_dir):
                nm = entry.name
                if nm == bid or nm == f"group.{bid}":
                    candidates.append(("Group Containers", entry.path, True))
                elif any(p in nm for p in prefixes if p.count(".") >= 1):
                    candidates.append(("Group Containers", entry.path, True))
        except OSError:
            pass

    # Dedupe + existence-check + size
    found = []
    seen_paths = set()
    for category, path, shared in candidates:
        if path in seen_paths or not os.path.exists(path):
            continue
        seen_paths.add(path)
        sz = _path_size(path)
        found.append((category, path, sz, shared))
    return found


# ---------- Login items & launchd services ----------

LAUNCH_LOCATIONS = [
    ("User LaunchAgents (run at login)",
     os.path.expanduser("~/Library/LaunchAgents"), "user_agent", False),
    ("System LaunchAgents (run at any user login)",
     "/Library/LaunchAgents", "system_agent", False),
    ("System LaunchDaemons (run at boot — admin to remove)",
     "/Library/LaunchDaemons", "system_daemon", True),
]


def find_launch_items(include_apple=False):
    """Walk launchd plist locations. Returns list of dicts."""
    items = []
    for cat, dirpath, kind, needs_admin in LAUNCH_LOCATIONS:
        if not os.path.isdir(dirpath):
            continue
        try:
            entries = list(os.scandir(dirpath))
        except OSError:
            continue
        for entry in entries:
            if not entry.name.endswith(".plist"):
                continue
            try:
                with open(entry.path, "rb") as f:
                    data = plistlib.load(f)
            except (OSError, plistlib.InvalidFileException, ValueError):
                continue
            label = data.get("Label", entry.name[:-6])
            if not include_apple and label.startswith("com.apple."):
                continue
            program_args = data.get("ProgramArguments") or []
            program_path = (data.get("Program")
                            or (program_args[0] if program_args else None)
                            or data.get("BundleProgram"))
            program_display = (data.get("Program")
                               or " ".join(program_args)
                               or data.get("BundleProgram", "")
                               or "—")
            program_exists = bool(program_path) and os.path.exists(program_path)
            items.append({
                "category": cat,
                "kind": kind,
                "needs_admin": needs_admin,
                "plist_path": entry.path,
                "label": label,
                "program": program_display,
                "program_path": program_path,
                "program_exists": program_exists,
                "run_at_load": bool(data.get("RunAtLoad", False)),
                "keep_alive": bool(data.get("KeepAlive", False)),
                "start_interval": data.get("StartInterval"),
                "size": _path_size(entry.path),
            })
    return items


def get_user_login_items():
    """Return list of {name, path, exists} via System Events."""
    script = (
        'tell application "System Events"\n'
        '  set output to ""\n'
        '  repeat with li in (every login item)\n'
        '    set output to output & (name of li) & "|||" & (path of li) & linefeed\n'
        '  end repeat\n'
        '  return output\n'
        'end tell'
    )
    try:
        r = subprocess.run(["osascript", "-e", script],
                           capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return []
        out = []
        for line in r.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            name, _, path = line.partition("|||")
            name = name.strip()
            path = path.strip()
            out.append({
                "name": name,
                "path": path,
                "exists": bool(path) and os.path.exists(path),
            })
        return out
    except Exception:
        return []


def get_loaded_launchctl_labels():
    """Set of labels currently loaded in user's launchctl."""
    try:
        r = subprocess.run(["launchctl", "list"],
                           capture_output=True, text=True, timeout=8)
        if r.returncode != 0:
            return set()
        labels = set()
        for line in r.stdout.splitlines()[1:]:  # skip "PID Status Label" header
            parts = line.split(maxsplit=2)
            if len(parts) >= 3:
                labels.add(parts[2].strip())
        return labels
    except Exception:
        return set()


def remove_user_login_item(name):
    """Remove a user login item by name. Returns (ok, message)."""
    safe_name = name.replace('"', '\\"')
    try:
        r = subprocess.run(
            ["osascript", "-e",
             f'tell application "System Events" to delete login item "{safe_name}"'],
            capture_output=True, text=True, timeout=10,
        )
        ok = r.returncode == 0
        return ok, (r.stderr or r.stdout).strip()
    except Exception as e:
        return False, str(e)


# ---------- Orphan remnants finder ----------

NON_APP_FRAMEWORKS = {
    "crashreporter", "crashpad", "cloudkit", "clouddocs",
    "mobilesync", "spotlight", "icloud", "ilifeassetmanagement",
    "knowledge", "keyboardservices", "autosaveinformation",
    "syncedpreferences", "mds", "screencaptures",
    "applemediaservices", "callhistorydb",
    "geoservices", "gamekit", "passkit", "animoji",
    "familycircled", "networkserviceproxy", "diagnosticreports",
    "applearchive", "fontservices", "telephonyutilities",
}
TLD_PARTS = {"com", "org", "net", "io", "co", "me", "us", "uk", "app",
             "edu", "gov", "info", "tv", "ai"}
TEAMID_RE = re.compile(r"^[A-Z0-9]{10}$")


def _strip_remnant_ext(name):
    for ext in (".plist", ".savedState", ".binarycookies"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def _vendor_from_bundle(bid):
    parts = bid.split(".")
    if len(parts) < 2:
        return None
    if parts[0].lower() in TLD_PARTS:
        return parts[1].lower() if len(parts) >= 2 else None
    return parts[0].lower()


def _read_app_info(app_path):
    try:
        with open(os.path.join(app_path, "Contents", "Info.plist"), "rb") as f:
            return plistlib.load(f)
    except (OSError, plistlib.InvalidFileException, ValueError):
        return None


def _read_app_entitlements(app_path):
    """Return (team_id, set_of_group_containers) by reading codesign entitlements."""
    try:
        r = subprocess.run(
            ["codesign", "-d", "--entitlements", "-", "--xml", app_path],
            capture_output=True, timeout=5,
        )
        if r.returncode != 0:
            return None, set()
        data = r.stdout
        ix = data.find(b"<?xml")
        if ix < 0:
            return None, set()
        info = plistlib.loads(data[ix:])
        team = info.get("com.apple.developer.team-identifier")
        groups = info.get("com.apple.security.application-groups", []) or []
        if not isinstance(groups, list):
            groups = []
        return team, set(groups)
    except Exception:
        return None, set()


def _build_alive_set(apps):
    """Collect bundle ids, name strings, vendor tokens, claimed group-containers,
    and team IDs from installed apps."""
    alive_bids = set()
    claimed_groups = set()
    team_ids = set()
    names_lower = set()
    vendors = set()

    def add_app(bid, display, name):
        if bid:
            alive_bids.add(bid)
            v = _vendor_from_bundle(bid)
            if v and len(v) >= 4:
                vendors.add(v)
        if display:
            names_lower.add(display.lower())
            for tok in display.replace("-", " ").replace("_", " ").split():
                if len(tok) >= 4:
                    vendors.add(tok.lower())
        if name:
            names_lower.add(name.lower())

    for a in apps:
        add_app(a["bundle_id"], a["display"], a["name"])

    # Pull /System/Applications too so Apple data isn't flagged as orphan
    sys_app_paths = []
    for d in ("/System/Applications",):
        if not os.path.isdir(d):
            continue
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for entry in entries:
            if entry.name.endswith(".app"):
                sys_app_paths.append(entry.path)
                info = _read_app_info(entry.path)
                if info:
                    add_app(info.get("CFBundleIdentifier", ""),
                            info.get("CFBundleDisplayName") or info.get("CFBundleName"),
                            entry.name[:-4])
            elif entry.is_dir(follow_symlinks=False):
                try:
                    for sub in os.scandir(entry.path):
                        if sub.name.endswith(".app"):
                            sys_app_paths.append(sub.path)
                            info = _read_app_info(sub.path)
                            if info:
                                add_app(info.get("CFBundleIdentifier", ""),
                                        info.get("CFBundleDisplayName")
                                            or info.get("CFBundleName"),
                                        sub.name[:-4])
                except OSError:
                    pass

    # Read entitlements for every installed third-party app in parallel —
    # captures the Group Containers each app actually claims.
    third_party_paths = [a["path"] for a in apps if not a.get("is_system")]
    with ThreadPoolExecutor(max_workers=8) as ex:
        for team, groups in ex.map(_read_app_entitlements, third_party_paths):
            if team:
                team_ids.add(team)
            claimed_groups.update(groups)

    return alive_bids, names_lower, vendors, claimed_groups, team_ids


def _bundle_id_alive(base, alive_bids):
    if base in alive_bids:
        return True
    parts = base.split(".")
    for i in range(len(parts), 1, -1):
        if ".".join(parts[:i]) in alive_bids:
            return True
    return False


def _is_alive(entry_name, alive_bids, names_lower, vendors,
              claimed_groups, team_ids):
    base = _strip_remnant_ext(entry_name)
    base_l = base.lower()

    if base.startswith("com.apple.") or base.startswith("group.com.apple."):
        return True
    if base_l in NON_APP_FRAMEWORKS:
        return True
    # Group Container the apps explicitly claim via entitlements.
    if base in claimed_groups:
        return True
    if _bundle_id_alive(base, alive_bids):
        return True
    if base.startswith("group.") and _bundle_id_alive(base[6:], alive_bids):
        return True
    parts = base.split(".")
    if len(parts) >= 2 and TEAMID_RE.match(parts[0]):
        # Team-id prefix: trust it if we know the team owns at least one app.
        if parts[0] in team_ids:
            return True
        rest = ".".join(parts[1:])
        if rest.startswith("group."):
            rest = rest[6:]
        if _bundle_id_alive(rest, alive_bids):
            return True
    if base_l in names_lower:
        return True
    for v in vendors:
        if v in base_l:
            return True
    return False


def find_orphan_remnants():
    """Return list of (category, path, size) for Library entries with no matching app."""
    apps = find_installed_apps()
    alive_bids, names_lower, vendors, claimed_groups, team_ids = _build_alive_set(apps)
    home = os.path.expanduser("~")

    locations = [
        ("Containers",          f"{home}/Library/Containers",                  "dir"),
        ("Group Containers",    f"{home}/Library/Group Containers",            "dir"),
        ("Application Support", f"{home}/Library/Application Support",         "dir"),
        ("Caches",              f"{home}/Library/Caches",                      "dir"),
        ("Preferences",         f"{home}/Library/Preferences",                 "plist"),
        ("Saved State",         f"{home}/Library/Saved Application State",    "savedstate"),
        ("HTTPStorages",        f"{home}/Library/HTTPStorages",                "any"),
        ("WebKit",              f"{home}/Library/WebKit",                      "dir"),
        ("Cookies",             f"{home}/Library/Cookies",                     "cookie"),
        ("Logs",                f"{home}/Library/Logs",                        "dir"),
    ]

    orphans = []
    for cat, loc, kind in locations:
        if not os.path.isdir(loc):
            continue
        try:
            entries = list(os.scandir(loc))
        except OSError:
            continue
        for entry in entries:
            nm = entry.name
            if kind == "dir" and not entry.is_dir(follow_symlinks=False):
                continue
            if kind == "plist" and not nm.endswith(".plist"):
                continue
            if kind == "savedstate" and not nm.endswith(".savedState"):
                continue
            if kind == "cookie" and not nm.endswith(".binarycookies"):
                continue
            if _is_alive(nm, alive_bids, names_lower, vendors,
                         claimed_groups, team_ids):
                continue
            orphans.append((cat, entry.path, _path_size(entry.path)))

    orphans.sort(key=lambda x: x[2], reverse=True)
    return orphans


# ---------- APFS local snapshots (macOS) ----------

SNAPSHOT_RE = re.compile(r"(\d{4}-\d{2}-\d{2}-\d{6})")


def list_local_snapshots():
    """Return list of dicts: {dt, name, date_str, mount}."""
    snapshots = []
    seen = set()
    for mount in ("/", "/System/Volumes/Data"):
        try:
            r = subprocess.run(
                ["tmutil", "listlocalsnapshots", mount],
                capture_output=True, text=True, timeout=10,
            )
        except (subprocess.SubprocessError, FileNotFoundError):
            continue
        for line in r.stdout.splitlines():
            line = line.strip()
            if "TimeMachine" not in line:
                continue
            m = SNAPSHOT_RE.search(line)
            if not m:
                continue
            date_str = m.group(1)
            if date_str in seen:
                continue
            seen.add(date_str)
            try:
                dt = datetime.strptime(date_str, "%Y-%m-%d-%H%M%S")
            except ValueError:
                continue
            snapshots.append({"dt": dt, "name": line, "date_str": date_str,
                              "mount": mount})
    snapshots.sort(key=lambda s: s["dt"], reverse=True)
    return snapshots


def delete_snapshot_by_date(date_str: str):
    """Returns (ok: bool, message: str)."""
    try:
        r = subprocess.run(
            ["tmutil", "deletelocalsnapshots", date_str],
            capture_output=True, text=True, timeout=120,
        )
        msg = (r.stdout + r.stderr).strip()
        return r.returncode == 0, msg
    except Exception as e:
        return False, str(e)


def disk_stats(path: str = "/"):
    """Return (total, used, free) bytes via POSIX statvfs."""
    s = os.statvfs(path)
    total = s.f_blocks * s.f_frsize
    free = s.f_bavail * s.f_frsize
    used = total - free
    return total, used, free


def humanize_age(td):
    secs = int(td.total_seconds())
    if secs < 0:
        return "future"
    if secs < 60:
        return f"{secs}s"
    if secs < 3600:
        return f"{secs // 60}m"
    if secs < 86400:
        return f"{secs // 3600}h"
    days = secs // 86400
    return f"{days}d"


# ---------- Duplicate finder ----------

def find_duplicates(files, progress_cb=None, cancel_flag=None, min_size=4096):
    """Return list of (size, [paths]) for exact duplicate groups."""
    by_size = defaultdict(list)
    for f in files:
        if f.size >= min_size:
            by_size[f.size].append(f.path)

    candidates = [(sz, paths) for sz, paths in by_size.items() if len(paths) > 1]
    candidates.sort(key=lambda x: x[0] * len(x[1]), reverse=True)

    groups = []
    total = sum(len(p) for _, p in candidates)
    done = 0
    for sz, paths in candidates:
        if cancel_flag and cancel_flag[0]:
            break
        # Two-pass hash: first 16KB, then full hash for matching prefixes.
        by_prefix = defaultdict(list)
        for p in paths:
            if cancel_flag and cancel_flag[0]:
                break
            try:
                with open(p, "rb") as fh:
                    prefix = fh.read(16384)
                by_prefix[hashlib.blake2b(prefix, digest_size=16).digest()].append(p)
            except (OSError, PermissionError):
                pass
            done += 1
            if progress_cb and done % 50 == 0:
                progress_cb(done, total)
        for prefix_hash, ps in by_prefix.items():
            if len(ps) < 2:
                continue
            by_full = defaultdict(list)
            for p in ps:
                try:
                    h = hashlib.blake2b(digest_size=16)
                    with open(p, "rb") as fh:
                        for chunk in iter(lambda: fh.read(1 << 20), b""):
                            h.update(chunk)
                    by_full[h.digest()].append(p)
                except (OSError, PermissionError):
                    pass
            for _, dup_paths in by_full.items():
                if len(dup_paths) > 1:
                    groups.append((sz, sorted(dup_paths)))
    groups.sort(key=lambda g: g[0] * (len(g[1]) - 1), reverse=True)
    return groups


# ---------- Main UI ----------

class BreadcrumbBar(ttk.Frame):
    """Clickable path navigator. Each segment jumps to that level of the tree."""
    SEPARATOR = "›"
    LINK_FG = "#06c"
    LINK_HOVER_FG = "#024"
    CURRENT_FG = "#222"
    DIM_FG = "#888"

    def __init__(self, parent, on_navigate):
        super().__init__(parent)
        self.on_navigate = on_navigate

    def _clear(self):
        for w in self.winfo_children():
            w.destroy()

    def set_text(self, text, dim=True):
        self._clear()
        ttk.Label(self, text=text,
                  foreground=self.DIM_FG if dim else self.CURRENT_FG,
                  font=("TkDefaultFont", 12)).pack(side="left", padx=4)

    def set_node(self, node):
        self._clear()
        if node is None:
            return
        chain = []
        cur = node
        while cur:
            chain.append(cur)
            cur = cur.parent
        chain.reverse()

        home = os.path.expanduser("~")
        root = chain[0]
        root_label = root.path or "/"
        if root_label.startswith(home):
            root_label = "~" + root_label[len(home):]

        last_idx = len(chain) - 1
        # Truncate middle if too many drilled segments
        drilled = chain[1:]
        MAX_DRILLED = 6
        truncated = None
        if len(drilled) > MAX_DRILLED:
            head = drilled[:1]
            tail = drilled[-(MAX_DRILLED - 2):]
            truncated = (head, tail)

        # Root always rendered
        self._add_segment(root_label, root, is_current=(last_idx == 0))
        if truncated:
            head, tail = truncated
            for n in head:
                self._add_separator()
                self._add_segment(n.name, n, is_current=False)
            self._add_separator()
            ttk.Label(self, text="…", foreground=self.DIM_FG,
                      font=("TkDefaultFont", 12)).pack(side="left", padx=2)
            for n in tail:
                self._add_separator()
                self._add_segment(n.name, n, is_current=(n is chain[last_idx]))
        else:
            for i, n in enumerate(drilled, start=1):
                self._add_separator()
                self._add_segment(n.name, n, is_current=(i == last_idx))

    def _add_separator(self):
        ttk.Label(self, text=self.SEPARATOR, foreground=self.DIM_FG,
                  font=("TkDefaultFont", 13)).pack(side="left", padx=3)

    def _add_segment(self, text, node, is_current):
        if is_current:
            ttk.Label(self, text=text, foreground=self.CURRENT_FG,
                      font=("TkDefaultFont", 12, "bold")
                      ).pack(side="left", padx=2)
            return
        lbl = ttk.Label(self, text=text, foreground=self.LINK_FG,
                        cursor="pointinghand",
                        font=("TkDefaultFont", 12))
        lbl.pack(side="left", padx=2)
        lbl.bind("<Button-1>", lambda e, nn=node: self.on_navigate(nn))
        lbl.bind("<Enter>", lambda e: lbl.configure(
            font=("TkDefaultFont", 12, "underline"),
            foreground=self.LINK_HOVER_FG))
        lbl.bind("<Leave>", lambda e: lbl.configure(
            font=("TkDefaultFont", 12),
            foreground=self.LINK_FG))


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title("Disk Analyzer")
        root.geometry("1200x800")

        self.tree_root: Optional[Node] = None
        self.current: Optional[Node] = None
        self.rects = []
        self.cancel_flag = [False]
        self.color_mode = tk.StringVar(value="palette")  # "palette" or "category"
        self.filter_cat = tk.StringVar(value="all")
        self.search_var = tk.StringVar(value="")
        self._hover_id = None
        self._hover_idx = None

        self._build_ui()
        self._setup_keys()

    def _build_ui(self):
        bar = ttk.Frame(self.root, padding=6)
        bar.pack(fill="x")

        ttk.Button(bar, text="Choose Folder…", command=self.choose_folder).pack(side="left")
        ttk.Button(bar, text="Scan Home", command=lambda: self.start_scan(os.path.expanduser("~"))).pack(side="left", padx=4)
        ttk.Button(bar, text="Scan /", command=lambda: self.start_scan("/")).pack(side="left")
        self.up_btn = ttk.Button(bar, text="↑ Up", command=self.go_up, state="disabled")
        self.up_btn.pack(side="left", padx=12)
        self.cancel_btn = ttk.Button(bar, text="Cancel", command=self.cancel_scan, state="disabled")
        self.cancel_btn.pack(side="left")

        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=10)
        ttk.Label(bar, text="Color:").pack(side="left")
        ttk.Radiobutton(bar, text="Rainbow", value="palette",
                        variable=self.color_mode, command=self.render).pack(side="left")
        ttk.Radiobutton(bar, text="By category", value="category",
                        variable=self.color_mode, command=self.render).pack(side="left", padx=(0, 8))

        ttk.Label(bar, text="Show:").pack(side="left")
        for label, val in [("All", "all"), ("Junk only", CAT_JUNK),
                           ("User only", CAT_USER), ("Apps only", CAT_APP),
                           ("Hide system", "no_system")]:
            ttk.Radiobutton(bar, text=label, value=val,
                            variable=self.filter_cat,
                            command=self._on_filter_change).pack(side="left")

        bar2 = ttk.Frame(self.root, padding=(6, 0, 6, 6))
        bar2.pack(fill="x")
        ttk.Button(bar2, text="App Uninstaller",
                   command=self.open_uninstaller).pack(side="left")
        ttk.Button(bar2, text="Orphan Remnants",
                   command=self.open_orphans).pack(side="left", padx=4)
        ttk.Button(bar2, text="Login Items",
                   command=self.open_login_items).pack(side="left", padx=(0, 4))
        ttk.Button(bar2, text="Find Duplicates",
                   command=self.open_duplicates).pack(side="left", padx=(0, 4))
        ttk.Button(bar2, text="Large & Old Files",
                   command=self.open_large_old).pack(side="left", padx=(0, 4))
        ttk.Button(bar2, text="Junk Report",
                   command=self.open_junk_report).pack(side="left", padx=(0, 4))
        ttk.Button(bar2, text="Snapshots & Disk Space…",
                   command=self.open_snapshots).pack(side="left")
        self.legend = ttk.Label(bar2, text="", anchor="w")
        self.legend.pack(side="left", fill="x", expand=True, padx=12)

        # Breadcrumb path bar (own row, full width)
        bar3 = ttk.Frame(self.root, padding=(8, 4, 8, 4))
        bar3.pack(fill="x")
        self.breadcrumb = BreadcrumbBar(bar3, on_navigate=self._navigate_to)
        self.breadcrumb.pack(side="left", fill="x", expand=True)
        self.breadcrumb.set_text("No folder scanned — click Scan Home or Choose Folder above.")

        body = ttk.Frame(self.root)
        body.pack(fill="both", expand=True)

        self.canvas = tk.Canvas(body, bg="#222", highlightthickness=0)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda e: self.render())
        self.canvas.bind("<Motion>", self.on_motion)
        self.canvas.bind("<Leave>", self._on_canvas_leave)
        self.canvas.bind("<Button-1>", self.on_click)
        self.canvas.bind("<Button-2>", lambda e: self.go_up())
        self.canvas.bind("<Button-3>", self.on_right_click)

        side = ttk.Frame(body, width=340)
        side.pack(side="right", fill="y")
        side.pack_propagate(False)

        # Search box above list
        search_frame = ttk.Frame(side)
        search_frame.pack(fill="x", padx=8, pady=(8, 4))
        ttk.Label(search_frame, text="Filter:").pack(side="left")
        self.search_entry = ttk.Entry(search_frame, textvariable=self.search_var)
        self.search_entry.pack(side="left", fill="x", expand=True, padx=(4, 4))
        ttk.Button(search_frame, text="✕", width=2,
                   command=lambda: self.search_var.set("")).pack(side="left")
        self.search_var.trace_add("write", lambda *_: self._on_search_change())

        ttk.Label(side, text="Largest items (Cmd-click for multi-select)",
                  font=("TkDefaultFont", 11, "bold")
                  ).pack(anchor="w", padx=8, pady=(4, 4))
        list_frame = ttk.Frame(side)
        list_frame.pack(fill="both", expand=True, padx=8, pady=4)
        self.listbox = tk.Listbox(list_frame, font=("Menlo", 11),
                                   selectmode="extended", borderwidth=0,
                                   highlightthickness=1,
                                   highlightbackground="#ccc")
        sb = ttk.Scrollbar(list_frame, orient="vertical", command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=sb.set)
        self.listbox.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.listbox.bind("<Double-Button-1>", self.on_list_double)

        btns = ttk.Frame(side)
        btns.pack(fill="x", padx=8, pady=6)
        ttk.Button(btns, text="Reveal in Finder",
                   command=self.reveal_selected).pack(side="left")
        ttk.Button(btns, text="Move to Trash…",
                   command=self.trash_selected).pack(side="left", padx=4)

        self.status = ttk.Label(self.root, text="Ready", relief="sunken",
                                anchor="w", padding=4)
        self.status.pack(fill="x", side="bottom")

    def _setup_keys(self):
        self.root.bind("<BackSpace>", self._on_back_key)
        self.root.bind("<Escape>", self._on_escape_key)
        self.root.bind("<Command-f>", lambda e: self._focus_search())
        self.root.bind("<Command-F>", lambda e: self._focus_search())

    def _is_text_focus(self):
        f = self.root.focus_get()
        return isinstance(f, (tk.Entry, ttk.Entry, tk.Text))

    def _on_back_key(self, _e):
        if self._is_text_focus():
            return
        self.go_up()

    def _on_escape_key(self, _e):
        if self._is_text_focus():
            return
        if self.tree_root and self.current is not self.tree_root:
            self._navigate_to(self.tree_root)

    def _focus_search(self):
        self.search_entry.focus_set()
        self.search_entry.select_range(0, tk.END)

    def _navigate_to(self, node):
        if node is None:
            return
        self.current = node
        self.breadcrumb.set_node(node)
        self.render()
        self.update_listbox()

    def _on_search_change(self):
        # Re-render to update yellow highlights, refilter the list.
        self.render()
        self.update_listbox()

    # ----- scanning -----

    def choose_folder(self):
        d = filedialog.askdirectory(initialdir=os.path.expanduser("~"))
        if d:
            self.start_scan(d)

    def start_scan(self, path: str):
        self.cancel_flag = [False]
        self.cancel_btn.configure(state="normal")
        self.breadcrumb.set_text(f"Scanning {path}…")
        self.status.configure(text="Scanning…")
        self.canvas.delete("all")
        self.rects = []
        self._hover_id = None
        self._hover_idx = None
        threading.Thread(target=self._scan_worker, args=(path,), daemon=True).start()

    def cancel_scan(self):
        self.cancel_flag[0] = True

    def _scan_worker(self, path: str):
        def progress(n, p):
            self.root.after(0, lambda: self.status.configure(
                text=f"Scanned {n:,} files — {p}"))
        try:
            tree = scan(path, progress_cb=progress, cancel_flag=self.cancel_flag)
            self.root.after(0, lambda: self._scan_done(tree))
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Scan failed", str(e)))

    def _scan_done(self, tree: Node):
        self.cancel_btn.configure(state="disabled")
        self.tree_root = tree
        self.current = tree
        self.breadcrumb.set_node(tree)
        files = all_files(tree)
        # Per-category totals
        sums = defaultdict(int)
        for f in files:
            sums[f.category] += f.size
        legend_parts = []
        for cat in (CAT_JUNK, CAT_USER, CAT_APP, CAT_SYSTEM):
            legend_parts.append(f"{CAT_LABEL[cat]}: {human_size(sums[cat])}")
        self.legend.configure(text="   ".join(legend_parts))
        self.status.configure(text=f"Total: {human_size(tree.size)} — {len(files):,} files")
        self.render()
        self.update_listbox()

    # ----- filters -----

    def _on_filter_change(self):
        self.render()
        self.update_listbox()

    def _filtered_children(self, node: Node):
        f = self.filter_cat.get()
        out = []
        for c in node.children:
            if c.size <= 0:
                continue
            if f == "all":
                out.append(c)
            elif f == "no_system" and c.category != CAT_SYSTEM:
                out.append(c)
            elif c.category == f:
                out.append(c)
            elif c.is_dir:
                # If a folder contains some matching descendants, keep it.
                if self._has_descendant_in_filter(c, f):
                    out.append(c)
        return out

    def _has_descendant_in_filter(self, node: Node, f: str) -> bool:
        if f == "all":
            return True
        for c in node.children:
            if f == "no_system":
                if c.category != CAT_SYSTEM:
                    return True
            elif c.category == f:
                return True
            if c.is_dir and self._has_descendant_in_filter(c, f):
                return True
        return False

    # ----- render -----

    def render(self):
        self.canvas.delete("all")
        self.rects = []
        self._hover_id = None
        self._hover_idx = None

        w = self.canvas.winfo_width()
        h = self.canvas.winfo_height()
        if w < 10 or h < 10:
            return

        if not self.tree_root:
            self._draw_empty_state(w, h)
            return
        if not self.current:
            return

        children = self._filtered_children(self.current)
        if not children:
            self.canvas.create_text(
                w // 2, h // 2, anchor="center",
                text="(nothing in this folder matches the filter)",
                fill="#aaa", font=("TkDefaultFont", 12))
            return

        items = [(c.size, c) for c in children if c.size > 0]
        rects = squarify(items, 2, 2, w - 4, h - 4)
        mode = self.color_mode.get()
        q = self.search_var.get().lower().strip()

        for i, (rx, ry, rw, rh, node) in enumerate(rects):
            if rw < 1 or rh < 1:
                continue
            color = (CAT_COLOR[node.category] if mode == "category"
                     else PALETTE[i % len(PALETTE)])
            matched = bool(q) and q in node.name.lower()
            if matched:
                outline = "#FFEB3B"
                width = 3
            else:
                outline = "#fff" if node.is_dir else "#bbb"
                width = 1
            item_id = self.canvas.create_rectangle(
                rx, ry, rx + rw, ry + rh,
                fill=color, outline=outline, width=width)
            self.rects.append(
                (rx, ry, rx + rw, ry + rh, node, item_id, outline, width))
            if rw > 60 and rh > 22:
                label = node.name
                max_chars = max(3, int(rw / 7))
                if len(label) > max_chars:
                    label = label[:max_chars - 1] + "…"
                self.canvas.create_text(
                    rx + 5, ry + 4, anchor="nw", text=label,
                    fill="white", font=("TkDefaultFont", 11, "bold"))
                if rh > 38:
                    self.canvas.create_text(
                        rx + 5, ry + 22, anchor="nw",
                        text=human_size(node.size),
                        fill="#eee", font=("TkDefaultFont", 10))

    def _draw_empty_state(self, w, h):
        self.canvas.create_text(
            w // 2, h // 2 - 36, anchor="center",
            fill="#aaa", font=("TkDefaultFont", 22, "bold"),
            text="Disk Analyzer")
        self.canvas.create_text(
            w // 2, h // 2 - 6, anchor="center",
            fill="#888", font=("TkDefaultFont", 13),
            text="Scan a folder to see where your space is going.")
        self.canvas.create_text(
            w // 2, h // 2 + 22, anchor="center",
            fill="#888", font=("TkDefaultFont", 11),
            text='Click "Scan Home" or "Choose Folder…" above.')
        self.canvas.create_text(
            w // 2, h - 22, anchor="center",
            fill="#666", font=("TkDefaultFont", 10),
            text="Backspace = up · Esc = back to scan root · Cmd-F = filter")

    def update_listbox(self):
        self.listbox.delete(0, tk.END)
        if not self.current:
            self.up_btn.configure(state="disabled")
            return
        children = self._filtered_children(self.current)
        q = self.search_var.get().lower().strip()
        if q:
            children = [c for c in children if q in c.name.lower()]
        self._listbox_nodes = children[:200]
        for c in self._listbox_nodes:
            tag = {"system": "🔒", "junk": "🟢",
                   "user": "📄", "app": "📦"}.get(c.category, "•")
            kind = "📁" if c.is_dir else tag
            jl = junk_label(c.path)
            jl_str = f"  [{jl}]" if jl and not c.is_dir else ""
            self.listbox.insert(
                tk.END, f"{human_size(c.size):>10}  {kind} {c.name}{jl_str}")
        self.up_btn.configure(state="normal" if self.current.parent else "disabled")

    # ----- canvas interaction -----

    def on_motion(self, event):
        idx = self._hit_index(event.x, event.y)
        new_id = self.rects[idx][5] if idx is not None else None
        if new_id != self._hover_id:
            self._restore_hover()
            if new_id is not None:
                try:
                    self.canvas.itemconfigure(new_id, outline="#FFD54F", width=3)
                except tk.TclError:
                    pass
            self._hover_id = new_id
            self._hover_idx = idx
        if idx is not None:
            node = self.rects[idx][4]
            jl = junk_label(node.path)
            extra = f" — {jl}" if jl else ""
            self.status.configure(
                text=f"{node.path}  —  {human_size(node.size)}  "
                     f"[{CAT_LABEL[node.category]}]{extra}")
        elif self.current:
            self.status.configure(text=f"Total: {human_size(self.current.size)}")

    def _on_canvas_leave(self, _e):
        self._restore_hover()
        if self.current:
            self.status.configure(text=f"Total: {human_size(self.current.size)}")

    def _restore_hover(self):
        if self._hover_idx is None or self._hover_idx >= len(self.rects):
            self._hover_id = None
            self._hover_idx = None
            return
        try:
            _, _, _, _, _, item_id, outline, width = self.rects[self._hover_idx]
            self.canvas.itemconfigure(item_id, outline=outline, width=width)
        except (tk.TclError, IndexError, ValueError):
            pass
        self._hover_id = None
        self._hover_idx = None

    def on_click(self, event):
        node = self._hit(event.x, event.y)
        if node and node.is_dir:
            self._navigate_to(node)
        elif node:
            self.status.configure(text=f"File: {node.path} ({human_size(node.size)})")

    def on_right_click(self, event):
        node = self._hit(event.x, event.y)
        if not node:
            self.go_up()
            return
        m = tk.Menu(self.root, tearoff=0)
        m.add_command(label="Reveal in Finder",
                      command=lambda: reveal_in_finder(node.path))
        m.add_command(label=f"Move to Trash… ({human_size(node.size)})",
                      command=lambda: self.confirm_trash([node.path], [node.size]))
        if node.parent:
            m.add_separator()
            m.add_command(label="Up one level", command=self.go_up)
        try:
            m.tk_popup(event.x_root, event.y_root)
        finally:
            m.grab_release()

    def _hit(self, x, y):
        for entry in self.rects:
            x1, y1, x2, y2, node = entry[:5]
            if x1 <= x <= x2 and y1 <= y <= y2:
                return node
        return None

    def _hit_index(self, x, y):
        for i, entry in enumerate(self.rects):
            x1, y1, x2, y2 = entry[:4]
            if x1 <= x <= x2 and y1 <= y <= y2:
                return i
        return None

    def go_up(self):
        if self.current and self.current.parent:
            self._navigate_to(self.current.parent)

    def on_list_double(self, _event):
        sel = self.listbox.curselection()
        if not sel:
            return
        n = self._listbox_nodes[sel[0]]
        if n.is_dir:
            self._navigate_to(n)
        else:
            reveal_in_finder(n.path)

    def _selected_nodes(self):
        return [self._listbox_nodes[i] for i in self.listbox.curselection()]

    def reveal_selected(self):
        ns = self._selected_nodes()
        if not ns:
            return
        reveal_in_finder(ns[0].path)

    def trash_selected(self):
        ns = self._selected_nodes()
        if not ns:
            messagebox.showinfo("Nothing selected",
                                "Select one or more items in the list first.")
            return
        self.confirm_trash([n.path for n in ns], [n.size for n in ns])

    # ----- trash with mandatory confirmation -----

    def confirm_trash(self, paths, sizes):
        TrashConfirmDialog(self.root, paths, sizes, on_confirm=self._do_trash)

    def _do_trash(self, paths):
        ok, errors = move_to_trash(paths)
        if errors:
            messagebox.showerror("Trash errors",
                                 f"Moved {ok} of {len(paths)} items.\n\n" +
                                 "\n".join(errors))
        else:
            messagebox.showinfo("Moved to Trash",
                                f"Moved {ok} item(s) to Trash. "
                                "You can recover them from Finder → Trash.")
        # Rescan current root for accurate sizes
        if self.tree_root:
            self.start_scan(self.tree_root.path)

    # ----- duplicates -----

    def open_duplicates(self):
        if not self.tree_root:
            messagebox.showinfo("No scan", "Scan a folder first.")
            return
        DuplicatesWindow(self.root, self.tree_root, on_trash=self.confirm_trash)

    def open_junk_report(self):
        if not self.tree_root:
            messagebox.showinfo("No scan", "Scan a folder first.")
            return
        JunkReportWindow(self.root, self.tree_root, on_trash=self.confirm_trash)

    def open_large_old(self):
        if not self.tree_root:
            messagebox.showinfo("No scan", "Scan a folder first.")
            return
        LargeOldFilesWindow(self.root, self.tree_root, on_trash=self.confirm_trash)

    def open_snapshots(self):
        SnapshotsWindow(self.root)

    def open_uninstaller(self):
        AppUninstallerWindow(self.root, on_trash=self.confirm_trash)

    def open_orphans(self):
        OrphanRemnantsWindow(self.root, on_trash=self.confirm_trash)

    def open_login_items(self):
        LoginItemsWindow(self.root, on_trash=self.confirm_trash)


# ---------- Trash confirmation dialog ----------

class TrashConfirmDialog(tk.Toplevel):
    def __init__(self, parent, paths, sizes, on_confirm):
        super().__init__(parent)
        self.title("Confirm move to Trash")
        self.geometry("700x500")
        self.on_confirm = on_confirm
        self.paths = paths
        total = sum(sizes)

        ttk.Label(self, text=f"Move {len(paths)} item(s) to Trash — {human_size(total)}",
                  font=("Helvetica", 13, "bold")).pack(anchor="w", padx=12, pady=10)
        ttk.Label(self, text=("Items go to macOS Trash and can be restored from Finder. "
                              "Untick anything you want to keep."),
                  wraplength=660).pack(anchor="w", padx=12)

        frame = ttk.Frame(self)
        frame.pack(fill="both", expand=True, padx=12, pady=10)
        canvas = tk.Canvas(frame, highlightthickness=0)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=canvas.yview)
        inner = ttk.Frame(canvas)
        inner.bind("<Configure>",
                   lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=scroll.set)
        canvas.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        self.vars = []
        for p, sz in zip(paths, sizes):
            v = tk.BooleanVar(value=True)
            cb = ttk.Checkbutton(inner, variable=v,
                                 text=f"{human_size(sz):>10}   {p}")
            cb.pack(anchor="w")
            self.vars.append((v, p))

        btns = ttk.Frame(self)
        btns.pack(fill="x", padx=12, pady=10)
        ttk.Button(btns, text="Cancel", command=self.destroy).pack(side="right")
        ttk.Button(btns, text="Move to Trash",
                   command=self._confirm).pack(side="right", padx=6)

    def _confirm(self):
        chosen = [p for v, p in self.vars if v.get()]
        self.destroy()
        if chosen:
            self.on_confirm(chosen)


# ---------- Duplicates window ----------

class DuplicatesWindow(tk.Toplevel):
    def __init__(self, parent, tree_root, on_trash):
        super().__init__(parent)
        self.title("Duplicate files")
        self.geometry("900x600")
        self.on_trash = on_trash
        self.tree_root = tree_root
        self.cancel_flag = [False]
        self.groups = []

        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        ttk.Label(top, text="Scanning for exact duplicates (matching content)…",
                  font=("Helvetica", 11, "bold")).pack(side="left")
        self.progress = ttk.Label(top, text="")
        self.progress.pack(side="left", padx=10)
        ttk.Button(top, text="Cancel",
                   command=lambda: self.cancel_flag.__setitem__(0, True)).pack(side="right")

        cols = ("size", "count", "wasted", "sample")
        self.tree = ttk.Treeview(self, columns=cols, show="tree headings")
        self.tree.heading("#0", text="Group / File")
        self.tree.heading("size", text="File size")
        self.tree.heading("count", text="Copies")
        self.tree.heading("wasted", text="Wasted")
        self.tree.heading("sample", text="")
        self.tree.column("#0", width=460)
        self.tree.column("size", width=90, anchor="e")
        self.tree.column("count", width=60, anchor="e")
        self.tree.column("wasted", width=100, anchor="e")
        self.tree.column("sample", width=0, stretch=False)
        self.tree.pack(fill="both", expand=True, padx=8, pady=4)
        self.tree.bind("<Double-Button-1>", self._on_double)

        bot = ttk.Frame(self, padding=8)
        bot.pack(fill="x")
        ttk.Label(bot, text=("Pick which copies to keep. \"Keep one per group\" "
                             "auto-selects the shortest path; review before trashing."),
                  wraplength=500).pack(side="left")
        ttk.Button(bot, text="Keep one per group → trash the rest",
                   command=self._keep_one).pack(side="right")

        threading.Thread(target=self._worker, daemon=True).start()

    def _worker(self):
        files = all_files(self.tree_root)
        def prog(d, t):
            self.after(0, lambda: self.progress.configure(
                text=f"hashed {d:,}/{t:,}"))
        groups = find_duplicates(files, progress_cb=prog,
                                 cancel_flag=self.cancel_flag)
        self.after(0, lambda: self._populate(groups))

    def _populate(self, groups):
        self.groups = groups
        self.progress.configure(text=f"{len(groups):,} duplicate groups found")
        for sz, paths in groups:
            wasted = sz * (len(paths) - 1)
            gid = self.tree.insert("", "end",
                                    text=f"{len(paths)}× {os.path.basename(paths[0])}",
                                    values=(human_size(sz), len(paths), human_size(wasted), ""))
            for p in paths:
                self.tree.insert(gid, "end", text=p,
                                 values=("", "", "", "file"))

    def _on_double(self, _e):
        sel = self.tree.selection()
        if not sel:
            return
        item = self.tree.item(sel[0])
        if item["values"] and item["values"][-1] == "file":
            reveal_in_finder(item["text"])

    def _keep_one(self):
        if not self.groups:
            return
        to_trash = []
        sizes = []
        for sz, paths in self.groups:
            keeper = min(paths, key=len)
            for p in paths:
                if p != keeper:
                    to_trash.append(p)
                    sizes.append(sz)
        if not to_trash:
            messagebox.showinfo("Nothing to do", "No duplicates to remove.")
            return
        self.on_trash(to_trash, sizes)


# ---------- Junk report ----------

class JunkReportWindow(tk.Toplevel):
    def __init__(self, parent, tree_root, on_trash):
        super().__init__(parent)
        self.title("Junk report — likely-safe items")
        self.geometry("900x600")
        self.on_trash = on_trash

        # Walk both files and dir nodes, looking for top-level junk (don't double-count)
        junk_buckets = defaultdict(list)
        def walk(node):
            label = junk_label(node.path)
            if label:
                junk_buckets[label].append(node)
                return  # don't descend — counted as a bucket already
            if node.is_dir:
                for c in node.children:
                    walk(c)
        walk(tree_root)

        ttk.Label(self,
                  text="Items matching known-junk patterns. Review before trashing.",
                  font=("Helvetica", 11, "bold"),
                  padding=10).pack(anchor="w")

        cols = ("size", "count")
        self.tree = ttk.Treeview(self, columns=cols, show="tree headings")
        self.tree.heading("#0", text="Category / Path")
        self.tree.heading("size", text="Size")
        self.tree.heading("count", text="Items")
        self.tree.column("#0", width=560)
        self.tree.column("size", width=120, anchor="e")
        self.tree.column("count", width=80, anchor="e")
        self.tree.pack(fill="both", expand=True, padx=8, pady=4)
        self.tree.bind("<Double-Button-1>", self._on_double)

        self._node_for_iid = {}
        ordered = sorted(junk_buckets.items(),
                         key=lambda kv: -sum(n.size for n in kv[1]))
        for label, nodes in ordered:
            total = sum(n.size for n in nodes)
            gid = self.tree.insert("", "end",
                                    text=label,
                                    values=(human_size(total), len(nodes)))
            for n in sorted(nodes, key=lambda x: -x.size)[:200]:
                iid = self.tree.insert(gid, "end", text=n.path,
                                       values=(human_size(n.size), ""))
                self._node_for_iid[iid] = n

        bot = ttk.Frame(self, padding=8)
        bot.pack(fill="x")
        ttk.Button(bot, text="Trash selected (review first)",
                   command=self._trash_selected).pack(side="right")
        ttk.Button(bot, text="Trash entire selected category",
                   command=self._trash_category).pack(side="right", padx=6)

    def _on_double(self, _e):
        sel = self.tree.selection()
        if sel and sel[0] in self._node_for_iid:
            reveal_in_finder(self._node_for_iid[sel[0]].path)

    def _trash_selected(self):
        nodes = [self._node_for_iid[i] for i in self.tree.selection()
                 if i in self._node_for_iid]
        if not nodes:
            messagebox.showinfo("Nothing selected",
                                "Select individual paths (children of a category).")
            return
        self.on_trash([n.path for n in nodes], [n.size for n in nodes])

    def _trash_category(self):
        sel = self.tree.selection()
        if not sel:
            return
        # If parent (category) is selected, gather all its child nodes.
        gathered = []
        for iid in sel:
            if iid in self._node_for_iid:
                gathered.append(self._node_for_iid[iid])
            else:
                for child_iid in self.tree.get_children(iid):
                    if child_iid in self._node_for_iid:
                        gathered.append(self._node_for_iid[child_iid])
        if not gathered:
            return
        self.on_trash([n.path for n in gathered], [n.size for n in gathered])


# ---------- Large & Old files window ----------

class LargeOldFilesWindow(tk.Toplevel):
    SIZE_OPTIONS = [
        ("≥ 1 MB",     1 * 1024**2),
        ("≥ 10 MB",   10 * 1024**2),
        ("≥ 50 MB",   50 * 1024**2),
        ("≥ 100 MB", 100 * 1024**2),
        ("≥ 500 MB", 500 * 1024**2),
        ("≥ 1 GB",     1 * 1024**3),
        ("≥ 5 GB",     5 * 1024**3),
    ]
    AGE_OPTIONS = [
        ("any time",                   None),
        ("modified in last 30 days",   ("newer", 30)),
        ("modified in last year",      ("newer", 365)),
        ("older than 30 days",         ("older", 30)),
        ("older than 6 months",        ("older", 180)),
        ("older than 1 year",          ("older", 365)),
        ("older than 2 years",         ("older", 730)),
    ]

    def __init__(self, parent, tree_root, on_trash):
        super().__init__(parent)
        self.title("Large & Old Files")
        self.geometry("1080x680")
        self.tree_root = tree_root
        self.on_trash = on_trash
        self._file_lookup = {}
        self._sort_key = "size"
        self._sort_reverse = True

        # ---------- filters ----------
        ctl = ttk.LabelFrame(self, text="Filters", padding=10)
        ctl.pack(fill="x", padx=8, pady=(8, 4))

        ttk.Label(ctl, text="Min size:").grid(row=0, column=0, sticky="w")
        self.size_var = tk.StringVar(value="≥ 100 MB")
        size_cb = ttk.Combobox(ctl, textvariable=self.size_var,
                               values=[s[0] for s in self.SIZE_OPTIONS],
                               state="readonly", width=12)
        size_cb.grid(row=0, column=1, sticky="w", padx=(4, 18))
        size_cb.bind("<<ComboboxSelected>>", self._on_filter_change)

        ttk.Label(ctl, text="Date filter:").grid(row=0, column=2, sticky="w")
        self.age_var = tk.StringVar(value="older than 6 months")
        age_cb = ttk.Combobox(ctl, textvariable=self.age_var,
                              values=[a[0] for a in self.AGE_OPTIONS],
                              state="readonly", width=24)
        age_cb.grid(row=0, column=3, sticky="w", padx=(4, 18))
        age_cb.bind("<<ComboboxSelected>>", self._on_filter_change)

        ttk.Label(ctl, text="Extensions:").grid(row=0, column=4, sticky="w")
        self.ext_var = tk.StringVar(value="")
        ext_entry = ttk.Entry(ctl, textvariable=self.ext_var, width=22)
        ext_entry.grid(row=0, column=5, sticky="w", padx=(4, 4))
        ext_entry.bind("<Return>", self._on_filter_change)
        ext_entry.bind("<FocusOut>", self._on_filter_change)
        ttk.Label(ctl, text="(comma-sep, e.g. dmg,mov,zip)",
                  foreground="#777").grid(row=0, column=6, sticky="w")

        # presets
        prow = ttk.Frame(ctl)
        prow.grid(row=1, column=0, columnspan=7, sticky="w", pady=(8, 0))
        ttk.Label(prow, text="Presets:").pack(side="left")
        for label, sz, age, ext in [
            ("Big & Old",          "≥ 100 MB", "older than 6 months", ""),
            ("Stale Downloads",    "≥ 1 MB",   "older than 6 months", "dmg,zip,pkg,iso,exe"),
            ("Big media files",    "≥ 100 MB", "any time",            "mov,mp4,avi,mkv,m4v"),
            ("Old archives",       "≥ 10 MB",  "older than 1 year",   "zip,tar,gz,7z,rar,bz2"),
            ("Recent big files",   "≥ 100 MB", "modified in last 30 days", ""),
        ]:
            ttk.Button(prow, text=label,
                       command=lambda s=sz, a=age, e=ext:
                       self._apply_preset(s, a, e)).pack(side="left", padx=4)

        # ---------- results ----------
        tf = ttk.Frame(self)
        tf.pack(fill="both", expand=True, padx=8, pady=4)
        cols = ("size", "modified", "ext", "folder")
        self.tree = ttk.Treeview(tf, columns=cols, show="tree headings",
                                 selectmode="extended")
        self.tree.heading("#0", text="File",
                          command=lambda: self._sort_by("name"))
        self.tree.heading("size", text="Size  ▼",
                          command=lambda: self._sort_by("size"))
        self.tree.heading("modified", text="Modified",
                          command=lambda: self._sort_by("mtime"))
        self.tree.heading("ext", text="Type")
        self.tree.heading("folder", text="Folder")
        self.tree.column("#0", width=300)
        self.tree.column("size", width=90, anchor="e")
        self.tree.column("modified", width=130, anchor="w")
        self.tree.column("ext", width=70, anchor="w")
        self.tree.column("folder", width=440, anchor="w")
        self.tree.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.tree.bind("<Double-Button-1>", self._on_double)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        # ---------- bottom bar ----------
        bot = ttk.Frame(self, padding=8)
        bot.pack(fill="x")
        self.summary = ttk.Label(bot, text="", font=("Helvetica", 11))
        self.summary.pack(side="left")
        self.selection_label = ttk.Label(bot, text="", foreground="#0a6")
        self.selection_label.pack(side="left", padx=18)
        ttk.Button(bot, text="Select all",
                   command=lambda: self.tree.selection_set(
                       self.tree.get_children())).pack(side="left", padx=4)
        ttk.Button(bot, text="Reveal in Finder",
                   command=self._reveal).pack(side="left", padx=4)
        ttk.Button(bot, text="Move selected to Trash…",
                   command=self._trash_selected).pack(side="right")

        self.refresh()

    def _apply_preset(self, size_label, age_label, ext_text):
        self.size_var.set(size_label)
        self.age_var.set(age_label)
        self.ext_var.set(ext_text)
        self.refresh()

    def _on_filter_change(self, _e=None):
        self.refresh()

    def _sort_by(self, key):
        if self._sort_key == key:
            self._sort_reverse = not self._sort_reverse
        else:
            self._sort_key = key
            self._sort_reverse = (key == "size")  # size defaults to descending
        # Update arrows in headings
        for col, hkey, label in [("#0", "name", "File"),
                                  ("size", "size", "Size"),
                                  ("modified", "mtime", "Modified")]:
            arrow = ""
            if self._sort_key == hkey:
                arrow = "  ▼" if self._sort_reverse else "  ▲"
            self.tree.heading(col, text=label + arrow)
        self.refresh()

    def _matched_files(self):
        size_lookup = dict(self.SIZE_OPTIONS)
        age_lookup = dict(self.AGE_OPTIONS)
        min_size = size_lookup.get(self.size_var.get(), 0)
        age_filter = age_lookup.get(self.age_var.get(), None)

        ext_text = self.ext_var.get().strip().lower()
        if ext_text:
            exts = tuple("." + e.strip(". ") for e in ext_text.split(",")
                         if e.strip(". "))
        else:
            exts = None

        now = datetime.now().timestamp()
        cutoff = None
        direction = None
        if age_filter:
            direction, days = age_filter
            cutoff = now - days * 86400

        matches = []

        def walk(n):
            for c in n.children:
                if c.is_dir:
                    walk(c)
                    continue
                if c.size < min_size:
                    continue
                if exts and not c.name.lower().endswith(exts):
                    continue
                if cutoff is not None:
                    if direction == "older" and c.mtime > cutoff:
                        continue
                    if direction == "newer" and c.mtime < cutoff:
                        continue
                matches.append(c)

        walk(self.tree_root)
        return matches

    def refresh(self):
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self._file_lookup.clear()

        files = self._matched_files()

        if self._sort_key == "size":
            files.sort(key=lambda c: c.size, reverse=self._sort_reverse)
        elif self._sort_key == "mtime":
            files.sort(key=lambda c: c.mtime, reverse=self._sort_reverse)
        elif self._sort_key == "name":
            files.sort(key=lambda c: c.name.lower(), reverse=self._sort_reverse)

        capped = files[:5000]
        for c in capped:
            ext = os.path.splitext(c.name)[1].lstrip(".").lower() or "—"
            mod = (datetime.fromtimestamp(c.mtime).strftime("%Y-%m-%d")
                   if c.mtime else "—")
            folder = os.path.dirname(c.path)
            home = os.path.expanduser("~")
            if folder.startswith(home):
                folder = "~" + folder[len(home):]
            self._file_lookup[c.path] = c
            self.tree.insert("", "end", iid=c.path, text=c.name,
                             values=(human_size(c.size), mod, ext, folder))

        total = sum(c.size for c in files)
        suffix = f" (showing first 5,000)" if len(files) > 5000 else ""
        self.summary.configure(
            text=f"{len(files):,} matching files — {human_size(total)} total{suffix}")
        self.selection_label.configure(text="")

    def _on_select(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            self.selection_label.configure(text="")
            return
        nodes = [self._file_lookup[i] for i in sel if i in self._file_lookup]
        sel_total = sum(n.size for n in nodes)
        self.selection_label.configure(
            text=f"{len(nodes):,} selected — {human_size(sel_total)}")

    def _on_double(self, _e):
        sel = self.tree.selection()
        if sel:
            reveal_in_finder(sel[0])

    def _reveal(self):
        sel = self.tree.selection()
        if sel:
            reveal_in_finder(sel[0])

    def _trash_selected(self):
        sel = list(self.tree.selection())
        if not sel:
            messagebox.showinfo("Nothing selected",
                                "Select one or more files first.")
            return
        nodes = [self._file_lookup[i] for i in sel if i in self._file_lookup]
        if not nodes:
            return
        self.on_trash([n.path for n in nodes], [n.size for n in nodes])


# ---------- macOS local-snapshots window ----------

class SnapshotsWindow(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.title("Local Snapshots & Disk Space")
        self.geometry("820x620")
        self._snapshots = []
        self._busy = False

        header = ttk.Frame(self, padding=10)
        header.pack(fill="x")
        ttk.Label(header, text="APFS Local Snapshots",
                  font=("Helvetica", 14, "bold")).pack(anchor="w")
        ttk.Label(header, wraplength=780, foreground="#444",
                  text=("Time Machine creates local snapshots automatically — even with "
                        "no backup drive connected. They are point-in-time restore points "
                        "stored on this Mac and can occupy many gigabytes invisibly. "
                        "They are NOT your remote Time Machine backup; deleting them does "
                        "not affect external-drive backups. macOS will purge them when "
                        "disk fills, but you can reclaim that space immediately here.")
                  ).pack(anchor="w", pady=(4, 0))

        stats = ttk.LabelFrame(self, text="Disk space (boot volume)", padding=10)
        stats.pack(fill="x", padx=10, pady=8)
        self.stats_label = ttk.Label(stats, text="", justify="left",
                                     font=("Menlo", 11))
        self.stats_label.pack(anchor="w")

        list_frame = ttk.LabelFrame(self, text="Local snapshots",
                                    padding=4)
        list_frame.pack(fill="both", expand=True, padx=10, pady=6)

        cols = ("date", "age", "mount")
        self.tree = ttk.Treeview(list_frame, columns=cols,
                                 show="tree headings", selectmode="extended")
        self.tree.heading("#0", text="Snapshot ID")
        self.tree.heading("date", text="Created")
        self.tree.heading("age", text="Age")
        self.tree.heading("mount", text="Volume")
        self.tree.column("#0", width=380)
        self.tree.column("date", width=160, anchor="w")
        self.tree.column("age", width=80, anchor="e")
        self.tree.column("mount", width=160, anchor="w")
        sb = ttk.Scrollbar(list_frame, orient="vertical",
                           command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        btns = ttk.Frame(self, padding=10)
        btns.pack(fill="x")
        self.refresh_btn = ttk.Button(btns, text="Refresh",
                                       command=self.refresh)
        self.refresh_btn.pack(side="left")
        ttk.Button(btns, text="Select all",
                   command=lambda: self.tree.selection_set(
                       self.tree.get_children())).pack(side="left", padx=6)
        self.delete_sel_btn = ttk.Button(btns, text="Delete selected…",
                                          command=self.delete_selected)
        self.delete_sel_btn.pack(side="right")
        self.delete_all_btn = ttk.Button(btns, text="Delete ALL snapshots…",
                                          command=self.delete_all)
        self.delete_all_btn.pack(side="right", padx=6)

        self.status = ttk.Label(self, relief="sunken", anchor="w", padding=4)
        self.status.pack(fill="x", side="bottom")

        self.refresh()

    def refresh(self):
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self._snapshots = list_local_snapshots()
        now = datetime.now()
        for s in self._snapshots:
            self.tree.insert("", "end",
                             iid=s["date_str"],
                             text=s["name"],
                             values=(s["dt"].strftime("%Y-%m-%d %H:%M"),
                                     humanize_age(now - s["dt"]),
                                     s["mount"]))
        self._update_stats()
        n = len(self._snapshots)
        if n == 0:
            self.status.configure(
                text="No local snapshots found — nothing to reclaim from snapshots right now.")
        else:
            self.status.configure(text=f"{n} snapshot(s)")

    def _update_stats(self):
        try:
            total, used, free = disk_stats("/")
            data_total, data_used, data_free = disk_stats("/System/Volumes/Data")
        except OSError as e:
            self.stats_label.configure(text=f"(unable to read disk stats: {e})")
            return
        self.stats_label.configure(text=(
            f"Boot volume   total: {human_size(total):>10}   "
            f"used: {human_size(used):>10}   free: {human_size(free):>10}\n"
            f"Data volume   total: {human_size(data_total):>10}   "
            f"used: {human_size(data_used):>10}   free: {human_size(data_free):>10}\n"
            f"Snapshots found: {len(self._snapshots)}"
        ))

    def delete_selected(self):
        if self._busy:
            return
        sel = list(self.tree.selection())
        if not sel:
            messagebox.showinfo("Nothing selected",
                                "Select one or more snapshots to delete.")
            return
        targets = [s for s in self._snapshots if s["date_str"] in sel]
        self._confirm_and_delete(targets)

    def delete_all(self):
        if self._busy:
            return
        if not self._snapshots:
            messagebox.showinfo("No snapshots", "There are no local snapshots to delete.")
            return
        self._confirm_and_delete(list(self._snapshots))

    def _confirm_and_delete(self, targets):
        if not targets:
            return
        listing = "\n".join(f"  • {s['dt'].strftime('%Y-%m-%d %H:%M')}  ({s['mount']})"
                            for s in targets[:25])
        more = "" if len(targets) <= 25 else f"\n  …and {len(targets) - 25} more"
        msg = (f"Delete {len(targets)} local snapshot(s)?\n\n"
               f"{listing}{more}\n\n"
               "Snapshots are LOCAL restore points only. External-drive Time Machine "
               "backups are not affected. macOS will create new snapshots automatically "
               "as needed. This frees disk space immediately and cannot be undone.")
        if not messagebox.askyesno("Confirm snapshot deletion", msg, icon="warning"):
            return
        threading.Thread(target=self._delete_worker, args=(targets,),
                         daemon=True).start()

    def _delete_worker(self, targets):
        self._busy = True
        self.after(0, lambda: self.refresh_btn.configure(state="disabled"))
        self.after(0, lambda: self.delete_sel_btn.configure(state="disabled"))
        self.after(0, lambda: self.delete_all_btn.configure(state="disabled"))
        _, _, free_before = disk_stats("/")
        results = []
        for i, s in enumerate(targets, 1):
            self.after(0, lambda i=i, n=len(targets), d=s["date_str"]:
                       self.status.configure(
                           text=f"Deleting {i}/{n}: {d}…"))
            ok, msg = delete_snapshot_by_date(s["date_str"])
            results.append((s, ok, msg))
        _, _, free_after = disk_stats("/")
        freed = max(0, free_after - free_before)
        ok_count = sum(1 for _, o, _ in results if o)
        fail_count = len(results) - ok_count

        def finish():
            self._busy = False
            self.refresh_btn.configure(state="normal")
            self.delete_sel_btn.configure(state="normal")
            self.delete_all_btn.configure(state="normal")
            summary = (f"Deleted {ok_count} snapshot(s). "
                       f"Disk free space changed by ~{human_size(freed)}.")
            if fail_count:
                errors = "\n".join(
                    f"  • {s['date_str']}: {m or '(no message)'}"
                    for s, o, m in results if not o
                )[:1500]
                summary += f"\n\n{fail_count} failed:\n{errors}"
            messagebox.showinfo("Snapshot cleanup", summary)
            self.refresh()

        self.after(0, finish)


# ---------- App uninstaller window ----------

CATEGORY_ORDER = [
    "App Data", "Caches", "Preferences", "Saved State", "Containers",
    "Group Containers", "WebKit", "Cookies", "HTTP Storage", "Logs",
    "Login Items", "System App Data", "System Caches", "System Preferences",
    "System Launch Agents", "System Launch Daemons", "Privileged Helper",
]


class AppUninstallerWindow(tk.Toplevel):
    def __init__(self, parent, on_trash):
        super().__init__(parent)
        self.title("App Uninstaller")
        self.geometry("1200x740")
        self.on_trash = on_trash
        self._apps = []
        self._current_app = None
        self._remnant_vars = []  # (BooleanVar, path, size, shared)

        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        ttk.Label(top, text="Search:").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._filter_apps())
        ttk.Entry(top, textvariable=self.search_var,
                  width=30).pack(side="left", padx=4)
        self.refresh_btn = ttk.Button(top, text="Refresh",
                                       command=self._reload)
        self.refresh_btn.pack(side="right")
        ttk.Label(top, foreground="#666",
                  text=("Pick an app to see what gets removed. Items go to Trash; "
                        "review every checkbox before uninstalling.")
                  ).pack(side="left", padx=14)

        body = ttk.PanedWindow(self, orient="horizontal")
        body.pack(fill="both", expand=True, padx=8, pady=4)

        # ----- left: apps list -----
        left = ttk.Frame(body)
        body.add(left, weight=1)
        self.left_header = ttk.Label(left, text="Loading apps…",
                                      font=("Helvetica", 11, "bold"))
        self.left_header.pack(anchor="w", padx=4, pady=4)
        list_frame = ttk.Frame(left)
        list_frame.pack(fill="both", expand=True, padx=4, pady=4)
        self.apps_tree = ttk.Treeview(list_frame, columns=("size", "version"),
                                       show="tree headings", selectmode="browse")
        self.apps_tree.heading("#0", text="App")
        self.apps_tree.heading("size", text="Size")
        self.apps_tree.heading("version", text="Version")
        self.apps_tree.column("#0", width=240)
        self.apps_tree.column("size", width=80, anchor="e")
        self.apps_tree.column("version", width=80, anchor="w")
        sb = ttk.Scrollbar(list_frame, orient="vertical",
                           command=self.apps_tree.yview)
        self.apps_tree.configure(yscrollcommand=sb.set)
        self.apps_tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.apps_tree.bind("<<TreeviewSelect>>", self._on_app_select)

        # ----- right: detail -----
        right = ttk.Frame(body)
        body.add(right, weight=2)

        head = ttk.Frame(right, padding=8)
        head.pack(fill="x")
        self.app_title = ttk.Label(head, text="Select an app",
                                    font=("Helvetica", 14, "bold"))
        self.app_title.pack(anchor="w")
        self.app_subtitle = ttk.Label(head, text="", foreground="#666")
        self.app_subtitle.pack(anchor="w")
        self.app_total = ttk.Label(head, text="",
                                    font=("Helvetica", 12, "bold"),
                                    foreground="#0a6")
        self.app_total.pack(anchor="w", pady=(4, 0))

        rem_frame = ttk.LabelFrame(right,
            text="Files to remove (uncheck anything to keep)", padding=4)
        rem_frame.pack(fill="both", expand=True, padx=8, pady=4)

        self.canvas = tk.Canvas(rem_frame, highlightthickness=0)
        sb2 = ttk.Scrollbar(rem_frame, orient="vertical",
                            command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas)
        self._inner_window = self.canvas.create_window((0, 0), window=self.inner,
                                                        anchor="nw")
        self.canvas.configure(yscrollcommand=sb2.set)
        self.inner.bind("<Configure>", lambda e: self.canvas.configure(
            scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(
            self._inner_window, width=e.width))
        # Mac trackpad scrolling
        self.canvas.bind_all("<MouseWheel>",
                              lambda e: self.canvas.yview_scroll(
                                  int(-e.delta), "units"))
        self.canvas.pack(side="left", fill="both", expand=True)
        sb2.pack(side="right", fill="y")

        bot = ttk.Frame(right, padding=8)
        bot.pack(fill="x")
        ttk.Button(bot, text="Select all",
                   command=self._select_all).pack(side="left")
        ttk.Button(bot, text="Deselect all",
                   command=self._deselect_all).pack(side="left", padx=4)
        ttk.Button(bot, text="Reveal app in Finder",
                   command=self._reveal_app).pack(side="left", padx=12)
        self.uninstall_btn = ttk.Button(bot,
                                         text="Uninstall (move to Trash)…",
                                         command=self._uninstall,
                                         state="disabled")
        self.uninstall_btn.pack(side="right")

        self.status = ttk.Label(self, relief="sunken", anchor="w", padding=4)
        self.status.pack(fill="x", side="bottom")

        self._reload()

    def destroy(self):
        try:
            self.canvas.unbind_all("<MouseWheel>")
        except tk.TclError:
            pass
        super().destroy()

    def _reload(self):
        for iid in self.apps_tree.get_children():
            self.apps_tree.delete(iid)
        for w in self.inner.winfo_children():
            w.destroy()
        self.left_header.configure(text="Loading apps…")
        self.refresh_btn.configure(state="disabled")
        self.status.configure(text="Scanning /Applications…")
        threading.Thread(target=self._reload_worker, daemon=True).start()

    def _reload_worker(self):
        apps = find_installed_apps()
        self.after(0, lambda: self._populate_apps(apps))

    def _populate_apps(self, apps):
        self._apps = apps
        thirdparty = [a for a in apps if not a["is_system"]]
        self.left_header.configure(
            text=f"Installed apps — {len(thirdparty)} third-party "
                 f"(sorted by size)")
        self.refresh_btn.configure(state="normal")
        self.status.configure(
            text=f"{len(apps)} apps total, "
                 f"{human_size(sum(a['size'] for a in thirdparty))} third-party")
        self._filter_apps()

    def _filter_apps(self):
        q = self.search_var.get().lower().strip()
        for iid in self.apps_tree.get_children():
            self.apps_tree.delete(iid)
        for app in self._apps:
            if app["is_system"]:
                continue
            if q and (q not in app["name"].lower() and
                      q not in app["bundle_id"].lower() and
                      q not in app["display"].lower()):
                continue
            self.apps_tree.insert("", "end", iid=app["path"],
                                   text=app["name"],
                                   values=(human_size(app["size"]),
                                           app["version"]))

    def _on_app_select(self, _e):
        sel = self.apps_tree.selection()
        if not sel:
            return
        path = sel[0]
        app = next((a for a in self._apps if a["path"] == path), None)
        if not app:
            return
        self._current_app = app
        self.app_title.configure(text=app["display"])
        self.app_subtitle.configure(
            text=f"{app['bundle_id']}   v{app['version']}\n{app['path']}")
        for w in self.inner.winfo_children():
            w.destroy()
        self._remnant_vars = []
        ttk.Label(self.inner, text="Searching for related files…",
                  foreground="#666").pack(anchor="w", padx=8, pady=10)
        self.uninstall_btn.configure(state="disabled")
        self.app_total.configure(text="")
        threading.Thread(target=self._load_remnants_worker, args=(app,),
                         daemon=True).start()

    def _load_remnants_worker(self, app):
        remnants = find_app_remnants(app)
        self.after(0, lambda: self._populate_remnants(app, remnants))

    def _populate_remnants(self, app, remnants):
        # If user moved on, ignore
        if self._current_app is not app:
            return
        for w in self.inner.winfo_children():
            w.destroy()
        self._remnant_vars = []
        home = os.path.expanduser("~")

        def short(p):
            return ("~" + p[len(home):]) if p.startswith(home) else p

        # App bundle (always first)
        ttk.Label(self.inner, text=f"App bundle  ({human_size(app['size'])})",
                  font=("Helvetica", 11, "bold")).pack(anchor="w",
                                                        padx=6, pady=(8, 2))
        v = tk.BooleanVar(value=True)
        ttk.Checkbutton(self.inner, variable=v,
                        text=f"  {human_size(app['size']):>10}   {app['path']}"
                        ).pack(anchor="w", padx=20)
        self._remnant_vars.append((v, app["path"], app["size"], False))

        # Group remnants by category, ordered
        by_cat = defaultdict(list)
        for cat, path, sz, shared in remnants:
            by_cat[cat].append((path, sz, shared))
        ordered = [c for c in CATEGORY_ORDER if c in by_cat] + \
                  [c for c in by_cat if c not in CATEGORY_ORDER]

        any_remnants = False
        for cat in ordered:
            entries = by_cat[cat]
            if not entries:
                continue
            any_remnants = True
            cat_total = sum(sz for _, sz, _ in entries)
            ttk.Label(self.inner,
                      text=f"{cat}  ({human_size(cat_total)})",
                      font=("Helvetica", 11, "bold")).pack(
                          anchor="w", padx=6, pady=(8, 2))
            for path, sz, shared in entries:
                default_check = not shared
                var = tk.BooleanVar(value=default_check)
                txt = f"  {human_size(sz):>10}   {short(path)}"
                if shared:
                    txt += "   ⚠ may be shared with other apps"
                ttk.Checkbutton(self.inner, variable=var, text=txt).pack(
                    anchor="w", padx=20)
                self._remnant_vars.append((var, path, sz, shared))

        if not any_remnants:
            ttk.Label(self.inner,
                      text="(no related Library files found)",
                      foreground="#888").pack(anchor="w", padx=20, pady=4)

        self._update_total()
        for var, *_ in self._remnant_vars:
            var.trace_add("write", lambda *_: self._update_total())
        self.uninstall_btn.configure(state="normal")

    def _update_total(self):
        total_checked = sum(sz for v, _, sz, _ in self._remnant_vars if v.get())
        total_all = sum(sz for _, _, sz, _ in self._remnant_vars)
        self.app_total.configure(
            text=f"Will reclaim: {human_size(total_checked)}   "
                 f"(of {human_size(total_all)} total)")

    def _select_all(self):
        for v, *_ in self._remnant_vars:
            v.set(True)

    def _deselect_all(self):
        for v, *_ in self._remnant_vars:
            v.set(False)

    def _reveal_app(self):
        if self._current_app:
            reveal_in_finder(self._current_app["path"])

    def _uninstall(self):
        if not self._current_app or not self._remnant_vars:
            return
        chosen = [(p, sz) for v, p, sz, _ in self._remnant_vars if v.get()]
        if not chosen:
            messagebox.showinfo("Nothing selected",
                                "Check at least one item to uninstall.")
            return
        paths = [p for p, _ in chosen]
        sizes = [sz for _, sz in chosen]
        # Note any system-protected paths that may need admin
        protected = [p for p, _ in chosen
                     if p.startswith("/Library/PrivilegedHelperTools")
                     or p.startswith("/Library/LaunchDaemons")]
        if protected:
            if not messagebox.askyesno(
                "Admin-protected items",
                "Some items may require admin permission to remove "
                "(LaunchDaemons, PrivilegedHelperTools).\n\n"
                "These can fail silently. Continue?\n\n"
                f"Affected paths:\n  " + "\n  ".join(protected[:5]) +
                ("\n  …" if len(protected) > 5 else "")):
                return
        self.on_trash(paths, sizes)
        # Remove the app from the list and reset
        self.after(2000, self._post_uninstall)

    def _post_uninstall(self):
        if not self._current_app:
            return
        if not os.path.exists(self._current_app["path"]):
            self._reload()


# ---------- Login items & launchd services window ----------

class LoginItemsWindow(tk.Toplevel):
    def __init__(self, parent, on_trash):
        super().__init__(parent)
        self.title("Login Items & Background Services")
        self.geometry("1180x720")
        self.on_trash = on_trash
        self._lookup = {}
        self._login_lookup = {}
        self._show_apple = tk.BooleanVar(value=False)

        head = ttk.Frame(self, padding=10)
        head.pack(fill="x")
        ttk.Label(head, text="Login Items & Background Services",
                  font=("TkDefaultFont", 14, "bold")).pack(anchor="w")
        ttk.Label(head, wraplength=1140, foreground="#444",
                  text=("Everything that auto-launches on this Mac. "
                        "Login Items open at user login. LaunchAgents run at "
                        "any user login. LaunchDaemons run at boot and need "
                        "admin in Terminal to remove. "
                        "Items marked ⚠ ORPHAN have a missing program path — "
                        "usually leftover from a trashed app and safe to remove.")
                  ).pack(anchor="w", pady=(4, 8))

        ctl = ttk.Frame(head)
        ctl.pack(fill="x")
        ttk.Checkbutton(ctl, text="Show Apple/system items",
                        variable=self._show_apple,
                        command=self._reload).pack(side="left")
        ttk.Button(ctl, text="Refresh",
                   command=self._reload).pack(side="right")
        self.summary_label = ttk.Label(ctl, text="Loading…", padding=(10, 0))
        self.summary_label.pack(side="left", padx=12)

        list_frame = ttk.Frame(self)
        list_frame.pack(fill="both", expand=True, padx=10, pady=4)
        cols = ("status", "program")
        self.tree = ttk.Treeview(list_frame, columns=cols,
                                  show="tree headings", selectmode="extended")
        self.tree.heading("#0", text="Label / Name")
        self.tree.heading("status", text="Status")
        self.tree.heading("program", text="Program")
        self.tree.column("#0", width=380)
        self.tree.column("status", width=200, anchor="w")
        self.tree.column("program", width=540, anchor="w")
        self.tree.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(list_frame, orient="vertical",
                           command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.tree.bind("<Double-Button-1>", self._on_double)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        # Visual styling for tags
        self.tree.tag_configure("orphan", foreground="#c33")
        self.tree.tag_configure("apple", foreground="#888")
        self.tree.tag_configure("loaded", foreground="#0a6")
        self.tree.tag_configure("admin", foreground="#a60")

        bot = ttk.Frame(self, padding=8)
        bot.pack(fill="x")
        self.sel_label = ttk.Label(bot, text="", foreground="#0a6")
        self.sel_label.pack(side="left")
        ttk.Button(bot, text="Reveal in Finder",
                   command=self._reveal).pack(side="left", padx=8)
        ttk.Button(bot, text="Remove selected…",
                   command=self._remove_selected).pack(side="right")

        self.status = ttk.Label(self, relief="sunken", anchor="w", padding=4)
        self.status.pack(fill="x", side="bottom")

        self._reload()

    def _reload(self):
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.summary_label.configure(text="Scanning launchd locations…")
        threading.Thread(target=self._reload_worker, daemon=True).start()

    def _reload_worker(self):
        items = find_launch_items(include_apple=self._show_apple.get())
        login = get_user_login_items()
        loaded = get_loaded_launchctl_labels()
        self.after(0, lambda: self._populate(items, login, loaded))

    def _populate(self, items, login, loaded):
        self._lookup.clear()
        self._login_lookup.clear()
        for iid in self.tree.get_children():
            self.tree.delete(iid)

        # Section: User login items (System Events)
        if login:
            section = self.tree.insert(
                "", "end", text=f"Login Items   ({len(login)})",
                values=("System Settings → Login Items", ""), open=True,
            )
            for li in login:
                tags = []
                bits = ["Open at Login"]
                if li["path"] and not li["exists"]:
                    bits.append("⚠ MISSING")
                    tags.append("orphan")
                iid = self.tree.insert(
                    section, "end", text=li["name"],
                    values=(" · ".join(bits), li["path"] or "—"),
                    tags=tuple(tags),
                )
                self._login_lookup[iid] = li

        # Group launchd plists by category
        by_cat = defaultdict(list)
        for it in items:
            by_cat[it["category"]].append(it)
        for cat, dirpath, kind, _ in LAUNCH_LOCATIONS:
            group = by_cat.get(cat, [])
            if not group:
                continue
            section = self.tree.insert(
                "", "end", text=f"{cat}   ({len(group)})",
                values=("", dirpath), open=True,
            )
            # orphans first, then by label
            group.sort(key=lambda x: (x["program_exists"], x["label"].lower()))
            for it in group:
                tags = []
                bits = []
                if it["label"] in loaded:
                    bits.append("⚡ Loaded")
                    tags.append("loaded")
                if it["run_at_load"]:
                    bits.append("Run at load")
                if it["keep_alive"]:
                    bits.append("KeepAlive")
                if it["start_interval"]:
                    bits.append(f"every {it['start_interval']}s")
                if not it["program_exists"]:
                    bits.append("⚠ ORPHAN")
                    tags.append("orphan")
                if it["needs_admin"]:
                    bits.append("admin to remove")
                    tags.append("admin")
                if it["label"].startswith("com.apple."):
                    tags.append("apple")
                if not bits:
                    bits.append("idle")
                iid = self.tree.insert(
                    section, "end", text=it["label"],
                    values=(" · ".join(bits), it["program"] or "—"),
                    tags=tuple(tags),
                )
                self._lookup[iid] = it

        n_orphans = sum(1 for it in items if not it["program_exists"])
        n_loaded = sum(1 for it in items if it["label"] in loaded)
        self.summary_label.configure(
            text=f"{len(login)} login items · "
                 f"{len(items)} launchd items "
                 f"({n_loaded} loaded, {n_orphans} orphans)")
        if self.status.winfo_exists():
            self.status.configure(
                text=("Tip: orphans are usually safe to remove. "
                      "Trashing a plist stops it loading next session — "
                      "running processes keep going until reboot."))

    def _on_select(self, _e):
        sel = self.tree.selection()
        targets = [iid for iid in sel
                   if iid in self._lookup or iid in self._login_lookup]
        self.sel_label.configure(
            text=f"{len(targets)} selected" if targets else "")

    def _on_double(self, _e):
        sel = self.tree.selection()
        if not sel:
            return
        iid = sel[0]
        if iid in self._lookup:
            reveal_in_finder(self._lookup[iid]["plist_path"])
        elif iid in self._login_lookup:
            li = self._login_lookup[iid]
            if li["path"] and li["exists"]:
                reveal_in_finder(li["path"])

    def _reveal(self):
        sel = self.tree.selection()
        if not sel:
            return
        iid = sel[0]
        if iid in self._lookup:
            reveal_in_finder(self._lookup[iid]["plist_path"])
        elif iid in self._login_lookup and self._login_lookup[iid]["path"]:
            reveal_in_finder(self._login_lookup[iid]["path"])

    def _remove_selected(self):
        sel = list(self.tree.selection())
        if not sel:
            messagebox.showinfo("Nothing selected",
                                "Select individual items to remove "
                                "(not the section headers).")
            return
        plists, sizes = [], []
        login_items, admin_paths = [], []
        for iid in sel:
            if iid in self._lookup:
                it = self._lookup[iid]
                if it["needs_admin"]:
                    admin_paths.append(it["plist_path"])
                else:
                    plists.append(it["plist_path"])
                    sizes.append(it.get("size") or _path_size(it["plist_path"]))
            elif iid in self._login_lookup:
                login_items.append(self._login_lookup[iid])
        if not (plists or login_items or admin_paths):
            return

        bullets = []
        if login_items:
            bullets.append(f"  • {len(login_items)} login item(s) (System Events)")
        if plists:
            bullets.append(f"  • {len(plists)} launch plist(s) → Trash")
        if admin_paths:
            bullets.append(f"  • {len(admin_paths)} system daemon(s) — "
                           "show Terminal command after")
        msg = ("Remove these items?\n\n" + "\n".join(bullets) +
               "\n\nLaunch plists go to macOS Trash; running processes keep "
               "running until next reboot but won't restart at login.")
        if admin_paths:
            msg += ("\n\nSystem daemons need admin — we can't remove them "
                    "directly, but we'll show the exact Terminal commands.")
        if not messagebox.askyesno("Confirm removal", msg, icon="warning"):
            return

        # Remove user login items first (synchronous, fast)
        login_failures = []
        for li in login_items:
            ok, err = remove_user_login_item(li["name"])
            if not ok:
                login_failures.append((li["name"], err))

        # Trash launch plists via existing review dialog
        if plists:
            self.on_trash(plists, sizes)

        # Show admin commands
        if admin_paths:
            cmds = "\n".join(f'sudo rm "{p}"' for p in admin_paths)
            messagebox.showinfo(
                "Manual removal needed (admin)",
                "These system daemons require admin password. "
                "Open Terminal and run:\n\n" + cmds +
                "\n\nThen come back and click Refresh.")

        if login_failures:
            err = "\n".join(f"  {n}: {m or '(empty error)'}"
                            for n, m in login_failures)
            messagebox.showerror(
                "Some login items failed",
                "macOS may need permission. Open System Settings → Privacy & "
                "Security → Automation and grant Disk Analyzer access to "
                "System Events.\n\n" + err)

        # Refresh after the trash dialog has likely completed
        self.after(2500, self._reload)


# ---------- Orphan remnants window ----------

class OrphanRemnantsWindow(tk.Toplevel):
    MIN_SIZE_OPTIONS = [
        ("any size",   0),
        ("≥ 100 KB",   100 * 1024),
        ("≥ 1 MB",       1024**2),
        ("≥ 10 MB",  10 * 1024**2),
        ("≥ 100 MB",100 * 1024**2),
    ]
    CAT_ORDER = ["Containers", "Group Containers", "Application Support",
                 "Caches", "WebKit", "HTTPStorages", "Saved State",
                 "Cookies", "Logs", "Preferences"]

    def __init__(self, parent, on_trash):
        super().__init__(parent)
        self.title("Orphaned Library Files")
        self.geometry("1140x700")
        self.on_trash = on_trash
        self._orphans = []
        self._lookup = {}

        head = ttk.Frame(self, padding=10)
        head.pack(fill="x")
        ttk.Label(head, text="Orphaned Library Files",
                  font=("Helvetica", 14, "bold")).pack(anchor="w")
        ttk.Label(head, wraplength=1100, foreground="#444",
                  text=("Files in ~/Library that don't match any currently-installed app. "
                        "Often left behind when apps were trashed manually, or migrated "
                        "from another Mac. Review carefully — some may belong to CLI tools, "
                        "frameworks, or apps installed outside /Applications. "
                        "Items go to Trash and can be restored.")
                  ).pack(anchor="w", pady=(4, 8))

        ctl = ttk.Frame(head)
        ctl.pack(fill="x", pady=(4, 0))
        ttk.Label(ctl, text="Min size:").pack(side="left")
        self.size_var = tk.StringVar(value="≥ 1 MB")
        cb = ttk.Combobox(ctl, textvariable=self.size_var,
                          values=[s[0] for s in self.MIN_SIZE_OPTIONS],
                          state="readonly", width=12)
        cb.pack(side="left", padx=(4, 12))
        cb.bind("<<ComboboxSelected>>", lambda e: self._refilter())
        self.refresh_btn = ttk.Button(ctl, text="Refresh",
                                       command=self._reload)
        self.refresh_btn.pack(side="right")
        self.summary = ttk.Label(ctl, text="Loading…")
        self.summary.pack(side="left", padx=10)

        list_frame = ttk.Frame(self)
        list_frame.pack(fill="both", expand=True, padx=10, pady=4)
        cols = ("size",)
        self.tree = ttk.Treeview(list_frame, columns=cols,
                                  show="tree headings", selectmode="extended")
        self.tree.heading("#0", text="Category / Path")
        self.tree.heading("size", text="Size")
        self.tree.column("#0", width=900)
        self.tree.column("size", width=110, anchor="e")
        self.tree.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(list_frame, orient="vertical",
                           command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.tree.bind("<Double-Button-1>", self._on_double)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        bot = ttk.Frame(self, padding=8)
        bot.pack(fill="x")
        self.sel_label = ttk.Label(bot, text="", foreground="#0a6")
        self.sel_label.pack(side="left")
        ttk.Button(bot, text="Reveal in Finder",
                   command=self._reveal).pack(side="left", padx=8)
        ttk.Button(bot, text="Move selected to Trash…",
                   command=self._trash).pack(side="right")

        self.status = ttk.Label(self, relief="sunken", anchor="w", padding=4)
        self.status.pack(fill="x", side="bottom")

        self._reload()

    def _reload(self):
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.summary.configure(text="Scanning Library…")
        self.refresh_btn.configure(state="disabled")
        self.status.configure(text="Building alive-app set and walking ~/Library…")
        threading.Thread(target=self._reload_worker, daemon=True).start()

    def _reload_worker(self):
        try:
            orphans = find_orphan_remnants()
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Scan failed", str(e)))
            return
        self.after(0, lambda: self._populate(orphans))

    def _populate(self, orphans):
        self._orphans = orphans
        self.refresh_btn.configure(state="normal")
        total = sum(sz for _, _, sz in orphans)
        self.status.configure(
            text=f"Found {len(orphans):,} orphan items, "
                 f"{human_size(total)} total. Filter, review, then trash.")
        self._refilter()

    def _refilter(self):
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self._lookup.clear()
        size_lookup = dict(self.MIN_SIZE_OPTIONS)
        min_size = size_lookup.get(self.size_var.get(), 0)

        by_cat = defaultdict(list)
        for cat, path, sz in self._orphans:
            if sz >= min_size:
                by_cat[cat].append((path, sz))

        ordered = [c for c in self.CAT_ORDER if c in by_cat] + \
                  [c for c in by_cat if c not in self.CAT_ORDER]

        home = os.path.expanduser("~")
        total = 0
        count = 0
        for cat in ordered:
            entries = sorted(by_cat[cat], key=lambda x: -x[1])
            cat_total = sum(sz for _, sz in entries)
            total += cat_total
            count += len(entries)
            gid = self.tree.insert(
                "", "end",
                text=f"{cat}  ({len(entries)} items, {human_size(cat_total)})",
                values=(human_size(cat_total),),
                open=cat_total >= 100 * 1024**2,
            )
            for path, sz in entries:
                short = ("~" + path[len(home):]) if path.startswith(home) else path
                iid = self.tree.insert(gid, "end", text=short,
                                        values=(human_size(sz),))
                self._lookup[iid] = (path, sz)

        suffix = " — your Library is clean!" if not count else ""
        self.summary.configure(
            text=f"{count:,} orphans matching filter — {human_size(total)} total{suffix}")
        self.sel_label.configure(text="")

    def _on_select(self, _e):
        sel = self.tree.selection()
        nodes = [self._lookup[i] for i in sel if i in self._lookup]
        if not nodes:
            self.sel_label.configure(text="")
            return
        sel_total = sum(sz for _, sz in nodes)
        self.sel_label.configure(
            text=f"{len(nodes)} selected — {human_size(sel_total)}")

    def _on_double(self, _e):
        sel = self.tree.selection()
        if sel and sel[0] in self._lookup:
            reveal_in_finder(self._lookup[sel[0]][0])

    def _reveal(self):
        sel = self.tree.selection()
        if sel and sel[0] in self._lookup:
            reveal_in_finder(self._lookup[sel[0]][0])

    def _trash(self):
        sel = list(self.tree.selection())
        if not sel:
            messagebox.showinfo("Nothing selected",
                                "Select individual items to trash, not category headers.")
            return
        nodes = [self._lookup[i] for i in sel if i in self._lookup]
        if not nodes:
            messagebox.showinfo("Nothing selected",
                                "Select individual items, not category headers.")
            return
        paths = [p for p, _ in nodes]
        sizes = [sz for _, sz in nodes]
        self.on_trash(paths, sizes)
        self.after(2000, self._reload)


def main():
    root = tk.Tk()
    try:
        root.tk.call("tk", "scaling", 1.5)
    except tk.TclError:
        pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
