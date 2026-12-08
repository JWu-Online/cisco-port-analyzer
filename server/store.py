"""
Server storage: settings, the switch list, the log folders, the run log, run locks, secret masking and pruning.

Files the server keeps for itself live in <data_dir>/server (settings.json, switches.csv, locks/). What it
collects goes under the log root, one folder per day. Nothing here ever holds a password.
"""

import csv
import io
import json
import os
import re
import shutil
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

COLLECTIONS = ("status", "macs", "nightly", "inactive")
DEFAULTS = {
    "status": {"on": False, "every": 5},
    "macs": {"on": False, "every": 60},
    "nightly": {"on": False, "at": "02:00"},
    "inactive": {"on": False, "at": "03:00", "day": "SUN", "months": 6},
}
SWITCH_FIELDS = ["address", "type", "protocol", "building", "location", "name"]   # same as app.SWITCH_FIELDS
DEFAULT_LOG_ROOT = r"D:\PortAnalyzerLogs"
DEFAULT_SETTINGS = {
    "log_root": DEFAULT_LOG_ROOT,
    "parallel": 8,
    "cli_timeout": 120,
    "snmp_timeout": 30,
    "run_as": "",                       # Windows account the scheduled tasks run as (setup.ps1 sets it)
    "snmp": {"version": "2c", "username": "", "auth_protocol": "SHA", "priv_protocol": "AES"},
}
KEEP_DAYS = 90
REMOVED = "<removed>"


def _atomic_write(path, data, encoding="utf-8"):
    """Write to a temp file in the same folder, then swap it in, so a reader never sees half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="") as f:
            f.write(data)
        os.replace(tmp, str(path))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class Store:
    def __init__(self, data_dir):
        self.dir = Path(data_dir) / "server"
        self.settings_file = self.dir / "settings.json"
        self.switches_file = self.dir / "switches.csv"

    # -- settings ----------------------------------------------------------
    def settings(self):
        saved = {}
        if self.settings_file.exists():
            try:
                saved = json.loads(self.settings_file.read_text(encoding="utf-8"))
            except ValueError:
                saved = {}
        out = {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULT_SETTINGS.items()}
        for key in ("log_root", "parallel", "cli_timeout", "snmp_timeout", "run_as"):
            if key in saved:
                out[key] = saved[key]
        out["snmp"].update({k: v for k, v in (saved.get("snmp") or {}).items() if k in out["snmp"]})
        out["collections"] = {name: {**DEFAULTS[name], **{k: v for k, v in
                                                          ((saved.get("collections") or {}).get(name) or {}).items()
                                                          if k in DEFAULTS[name]}}
                              for name in COLLECTIONS}
        return out

    def save_settings(self, settings):
        _atomic_write(self.settings_file, json.dumps(settings, indent=2))

    def log_root(self):
        return Path(self.settings()["log_root"])

    # -- switch list -------------------------------------------------------
    def switches(self):
        if not self.switches_file.exists():
            return []
        with open(self.switches_file, newline="", encoding="utf-8-sig") as f:
            return [{k: (r.get(k) or "") for k in SWITCH_FIELDS} for r in csv.DictReader(f)]

    def save_switches(self, rows):
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=SWITCH_FIELDS, extrasaction="ignore", lineterminator="\r\n")
        writer.writeheader()
        writer.writerows(rows)
        _atomic_write(self.switches_file, buf.getvalue(), encoding="utf-8-sig")

    def import_switches(self, csv_path):
        """Replace the list with a CSV (the PC app's export works). Returns how many switches were read."""
        with open(csv_path, newline="", encoding="utf-8-sig") as f:
            rows = [{k: (r.get(k) or "").strip() for k in SWITCH_FIELDS} for r in csv.DictReader(f)]
        rows = [r for r in rows if r["address"]]
        self.save_switches(rows)
        return len(rows)


# ---------------------------------------------------------------------------
# Folders and the logs
# ---------------------------------------------------------------------------
def day_dir(root, when):
    return Path(root) / when.strftime("%Y-%m-%d")


def switch_dir_name(address):
    """The folder (or file) name for a switch: its address, with anything a path can't hold turned into _."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", address.strip())


def append_jsonl(path, record):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def record_run(root, collection, started, ended, results, note=""):
    count = lambda s: sum(1 for r in results if r.get("status") == s)
    record = {
        "collection": collection,
        "started": started.isoformat(timespec="seconds"),
        "ended": ended.isoformat(timespec="seconds"),
        "seconds": round((ended - started).total_seconds(), 1),
        "ok": count("ok"), "failed": count("failed"), "skipped": count("skipped"),
        "switches": [{"address": r.get("address", ""), "name": r.get("name", ""),
                      "status": r.get("status", ""), "why": r.get("why", "")} for r in results],
        "note": note,
    }
    append_jsonl(day_dir(root, started) / "runs.jsonl", record)
    return record


def log_setting_change(root, user, what, old, new, when):
    append_jsonl(Path(root) / "settings-log.jsonl",
                 {"when": when.isoformat(timespec="seconds"), "user": user, "what": what, "old": old, "new": new})


# ---------------------------------------------------------------------------
# A run never overlaps itself
# ---------------------------------------------------------------------------
def pid_running(pid):
    if pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel32.OpenProcess(0x1000, False, pid)         # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() == 5                    # access denied: it exists, we can't look
        try:
            code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return True
            return code.value == 259                               # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _lock_holder_alive(path):
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return False                       # gone already
    if text.isdigit():
        return pid_running(int(text))
    # Empty or unreadable: maybe its owner is between creating and writing the PID. Give it a minute.
    try:
        return time.time() - path.stat().st_mtime < 60
    except OSError:
        return False


@contextmanager
def run_lock(data_dir, collection):
    """Yields True if this run got the lock for the collection, False if a previous run is still going."""
    path = Path(data_dir) / "server" / "locks" / (collection + ".lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    got = False
    for _ in range(3):
        try:
            fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            if _lock_holder_alive(path):
                break
            try:
                path.unlink()              # left by a process that's gone: take it over
            except OSError:
                pass
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(str(os.getpid()))
        got = True
        break
    try:
        yield got
    finally:
        if got:
            try:
                path.unlink()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Secrets never reach a saved file
# ---------------------------------------------------------------------------
# Default-safe: after any of these words (optionally past "level N" and an encryption type or key id), the next
# word is a secret and is masked. A line is only left alone when the word after "key" is a known structural word.
_SECRET_WORDS = re.compile(r"^(secret|password|password-encrypt|key|key-string|authentication-key|message-digest-key|"
                           r"server-key|pre-shared-key|community|md5|hmac-sha\S*)$", re.I)
_ID_WORDS = ("key", "authentication-key", "message-digest-key")      # these take a key id before the secret
_DIGEST = re.compile(r"^(md5|sha\S*|hmac-sha\S*)$", re.I)
_KEY_STRUCTURE = ("chain", "generate", "zeroize", "config-key", "pubkey-chain", "storage", "import", "export",
                  "decrypt", "encrypt", "label", "move", "update", "refresh")
_WORD = re.compile(r"\S+")
_SNMP_HOST = re.compile(r"(\bsnmp-server\s+host\s+\S+\s+(?:(?:informs|traps)\s+)?(?:version\s+\S+\s+)?"
                        r"(?:(?:auth|noauth|priv)\s+)?)(?!<removed>)\S+", re.I)
_SNMP_USER = re.compile(r"^\s*snmp-server\s+user\b", re.I)
_SNMP_USER_RULES = [
    (re.compile(r"\b(auth\s+\S+\s+)(?!<removed>)\S+", re.I), r"\1" + REMOVED),
    (re.compile(r"\b(priv\s+\S+\s+(?:\d+\s+)?)(?!<removed>)\S+", re.I), r"\1" + REMOVED),
]


def _mask_line(line):
    words = list(_WORD.finditer(line))
    texts = [w.group(0) for w in words]
    n = len(texts)
    masked = {}                                         # secret word index -> first word index to replace
    for i, word in enumerate(texts):
        if not _SECRET_WORDS.match(word) or i in masked:
            continue
        lower = word.lower()
        j = i + 1
        keep_type = False
        first = None
        if j >= n:
            continue
        if lower == "key" and texts[j].lower() in _KEY_STRUCTURE:
            continue
        if lower == "key" and i == 0 and n == 2 and texts[j].isdigit():
            continue                                    # " key 1": a key id inside a key chain
        if texts[j].lower() == "level" and j + 2 < n and texts[j + 1].isdigit():
            j += 2                                      # secret level 15 5 HASH (level and type stay)
            keep_type = True
        if j < n and texts[j].isdigit() and j + 1 < n and (len(texts[j]) == 1 or lower in _ID_WORDS):
            if not keep_type and lower not in _ID_WORDS[1:]:
                first = j                               # "secret 9 HASH" -> "secret <removed>"
            j += 1                                      # the encryption type (0/5/7/8/9) or the key id
            if lower in _ID_WORDS[1:] and j < n and _DIGEST.match(texts[j]):
                j += 1                                  # authentication-key 1 md5 [7] SECRET
                if j < n and texts[j].isdigit() and j + 1 < n and len(texts[j]) == 1:
                    j += 1
        if j < n and j not in masked and texts[j] != REMOVED:
            masked[j] = j if first is None else first
    for k in sorted(masked, reverse=True):
        line = line[:words[masked[k]].start()] + REMOVED + line[words[k].end():]
    return line


def mask_secrets(config_text):
    lines = []
    for line in config_text.split("\n"):
        line = _mask_line(line)
        line = _SNMP_HOST.sub(lambda m: m.group(1) + REMOVED, line)
        if _SNMP_USER.match(line):
            for pattern, repl in _SNMP_USER_RULES:
                line = pattern.sub(repl, line)
        lines.append(line)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Keeping
# ---------------------------------------------------------------------------
def prune(root, now, keep_days=KEEP_DAYS):
    """Delete status/ and macs/ from day folders older than keep_days. Never nightly, inactive or the logs."""
    removed = []
    root = Path(root)
    if not root.is_dir():
        return removed
    for day in sorted(root.iterdir()):
        if not day.is_dir() or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day.name):
            continue
        try:
            when = datetime.strptime(day.name, "%Y-%m-%d")
        except ValueError:
            continue
        if (now - when).days <= keep_days:
            continue
        for name in ("status", "macs"):
            folder = day / name
            if folder.is_dir():
                shutil.rmtree(str(folder))
                removed.append(str(folder))
    return removed
