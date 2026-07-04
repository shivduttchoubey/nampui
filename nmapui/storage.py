"""
nmapui.storage
~~~~~~~~~~~~~~
Persistent local storage for nmapui: scan history, favorite targets,
and user settings, saved as JSON under the user's home directory.

This is what turns nmapui from a "runs once, forgets everything" tool
into something usable day-to-day: your targets, your last scan options,
and your history survive restarts.
"""

import json
import os
import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

APP_DIR_NAME = ".nmapui"
HISTORY_FILE = "history.json"
FAVORITES_FILE = "favorites.json"
SETTINGS_FILE = "settings.json"
MAX_HISTORY_ENTRIES = 200


def _app_dir() -> Path:
    """Cross-platform app data directory: ~/.nmapui"""
    home = Path.home()
    d = home / APP_DIR_NAME
    d.mkdir(parents=True, exist_ok=True)
    return d


def _read_json(path: Path, default):
    if not path.exists():
        return default
    try:
        with open(path, "r") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return default


def _write_json(path: Path, data) -> bool:
    try:
        tmp = path.with_suffix(".tmp")
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2, default=str)
        tmp.replace(path)
        return True
    except OSError:
        return False


# ── Settings ──────────────────────────────────────────────────────────────

DEFAULT_SETTINGS = {
    "last_profile_index": 1,
    "last_timing": "T4 – Aggressive",
    "last_ports": "Top 1000",
    "service_detection": True,
    "os_detection": False,
    "verbose": True,
    "theme": "dark",
    "confirm_before_scan": False,
}


def load_settings() -> Dict[str, Any]:
    path = _app_dir() / SETTINGS_FILE
    data = _read_json(path, {})
    merged = dict(DEFAULT_SETTINGS)
    merged.update(data)
    return merged


def save_settings(settings: Dict[str, Any]) -> bool:
    path = _app_dir() / SETTINGS_FILE
    return _write_json(path, settings)


def reset_settings() -> bool:
    path = _app_dir() / SETTINGS_FILE
    return _write_json(path, DEFAULT_SETTINGS)


# ── Favorite targets ─────────────────────────────────────────────────────

def load_favorites() -> List[Dict[str, str]]:
    """Each favorite: {'name': 'Home Router', 'target': '192.168.1.1'}"""
    path = _app_dir() / FAVORITES_FILE
    return _read_json(path, [])


def save_favorites(favorites: List[Dict[str, str]]) -> bool:
    path = _app_dir() / FAVORITES_FILE
    return _write_json(path, favorites)


def add_favorite(name: str, target: str) -> List[Dict[str, str]]:
    favorites = load_favorites()
    # Replace if name already exists
    favorites = [f for f in favorites if f["name"] != name]
    favorites.append({"name": name, "target": target})
    favorites.sort(key=lambda f: f["name"].lower())
    save_favorites(favorites)
    return favorites


def remove_favorite(name: str) -> List[Dict[str, str]]:
    favorites = [f for f in load_favorites() if f["name"] != name]
    save_favorites(favorites)
    return favorites


# ── Scan history ──────────────────────────────────────────────────────────

def load_history() -> List[Dict[str, Any]]:
    path = _app_dir() / HISTORY_FILE
    return _read_json(path, [])


def save_history(history: List[Dict[str, Any]]) -> bool:
    # Trim to cap before writing, and drop raw scan output to keep file small —
    # full output is ephemeral / session-only, only metadata persists.
    trimmed = history[-MAX_HISTORY_ENTRIES:]
    slim = []
    for h in trimmed:
        slim.append({
            "ts": h.get("ts"),
            "date": h.get("date"),
            "target": h.get("target"),
            "cmd": h.get("cmd"),
            "hosts": h.get("hosts"),
            "open_ports": h.get("open_ports"),
            "vuln_count": h.get("vuln_count"),
        })
    path = _app_dir() / HISTORY_FILE
    return _write_json(path, slim)


def append_history_entry(entry: Dict[str, Any]) -> List[Dict[str, Any]]:
    history = load_history()
    entry = dict(entry)
    entry.setdefault("date", datetime.date.today().isoformat())
    history.append(entry)
    save_history(history)
    return history


def clear_history() -> bool:
    path = _app_dir() / HISTORY_FILE
    return _write_json(path, [])


# ── Diagnostics / info ────────────────────────────────────────────────────

def storage_location() -> str:
    return str(_app_dir())


def storage_summary() -> Dict[str, Any]:
    return {
        "location": storage_location(),
        "history_entries": len(load_history()),
        "favorites": len(load_favorites()),
        "settings_file_exists": (_app_dir() / SETTINGS_FILE).exists(),
    }
