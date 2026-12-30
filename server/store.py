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

COLLECTIONS = ("status", "macs", "nightly", "inactive", "config")
# "limit": seconds one switch may take in that collection before it's recorded as "timed out" (set it in
# settings.json, collections.<name>.limit). Every collection but config reads over SNMP (nightly walks a whole
# stack, macs the core's whole ARP table); config logs in to copy the full running-config, which over telnet
# on a big stack takes minutes.
# The once-a-day rule: each collection runs at most once a day, on weekdays, inside business hours (HOURS). So every
# collection has a start time ("at"), spread out so two never log in to the switches at once; inactive also has
# its weekday. collect.run refuses a run outside the hours or a second run the same day, whatever started it.
DEFAULTS = {
    "status": {"on": False, "at": "09:30", "limit": 120},
    "macs": {"on": False, "at": "10:30", "limit": 600},
    "nightly": {"on": False, "at": "11:30", "limit": 900},
    "inactive": {"on": False, "at": "14:00", "day": "MON", "months": 6, "limit": 900},
    "config": {"on": False, "at": "12:30", "limit": 900},
}
HOURS = {"start": "09:00", "end": "17:00", "days": ["MON", "TUE", "WED", "THU", "FRI"]}
WEEKDAY_NAMES = ("MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN")      # datetime.weekday() order
SWITCH_FIELDS = ["address", "type", "protocol", "building", "location", "name"]   # same as app.SWITCH_FIELDS
DEFAULT_LOG_ROOT = r"D:\PortAnalyzerLogs"
DEFAULT_SETTINGS = {
    "log_root": DEFAULT_LOG_ROOT,
    "parallel": 8,
    "cli_timeout": 120,                 # check-access only; a collection uses its own "limit"
    "snmp_timeout": 30,
    "run_as": "",                       # Windows account the scheduled tasks run as (setup.ps1 sets it)
    "snmp": {"version": "2c", "username": "", "auth_protocol": "SHA", "priv_protocol": "AES"},
    "hours": HOURS,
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
        out["hours"] = _clean_hours(saved.get("hours"))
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
        """Replace the list with a CSV (the PC app's export works). Returns how many switches were read.
        Raises ValueError, and leaves the list as it was, if the CSV gives no switches or has a bad address."""
        with open(csv_path, newline="", encoding="utf-8-sig") as f:
            rows = [{k: (r.get(k) or "").strip() for k in SWITCH_FIELDS} for r in csv.DictReader(f)]
        kept = []
        for n, row in enumerate(rows, 1):
            if not row["address"]:
                continue
            if not valid_address(row["address"]):
                raise ValueError(f"Row {n}: {row['address']!r} isn't an address or host name. Nothing was imported.")
            kept.append(row)
        if not kept:
            raise ValueError(f"No switches in {csv_path}: it needs an 'address' column with at least one address "
                             "(the PC app's switch list has one). Nothing was imported.")
        self.save_switches(kept)
        return len(kept)


# ---------------------------------------------------------------------------
# Folders and the logs
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Business hours: when a collection may run
# ---------------------------------------------------------------------------
_HHMM = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def _clean_hours(saved):
    """The business hours from settings.json, or the defaults for anything missing or malformed."""
    out = {"start": HOURS["start"], "end": HOURS["end"], "days": list(HOURS["days"])}
    if isinstance(saved, dict):
        for key in ("start", "end"):
            if isinstance(saved.get(key), str) and _HHMM.match(saved[key]):
                out[key] = saved[key]
        days = saved.get("days")
        if isinstance(days, list) and days and all(d in WEEKDAY_NAMES for d in days):
            out["days"] = [d for d in WEEKDAY_NAMES if d in days]
    if out["start"] >= out["end"]:
        out["start"], out["end"] = HOURS["start"], HOURS["end"]
    return out


def start_allowed(hours, at):
    """May a collection be scheduled to start at "HH:MM"? Inside the hours: start <= at < end."""
    return bool(isinstance(at, str) and _HHMM.match(at)) and hours["start"] <= at < hours["end"]


def hours_text(hours):
    days = hours["days"]
    if days == ["MON", "TUE", "WED", "THU", "FRI"]:
        span = "Monday to Friday"
    else:
        span = ", ".join(days)
    return f"{span}, {hours['start']} to {hours['end']}"


def why_not_now(hours, now):
    """"" if a run may happen at `now`, else the reason in words."""
    if WEEKDAY_NAMES[now.weekday()] not in hours["days"]:
        return f"not a business day (runs only {hours_text(hours)})"
    hhmm = now.strftime("%H:%M")
    if not hours["start"] <= hhmm < hours["end"]:
        return f"outside business hours (runs only {hours_text(hours)})"
    return ""


def ran_today(root, collection, now):
    """Did this collection already do a real run today (not one skipped or turned off)?"""
    path = day_dir(root, now) / "runs.jsonl"
    if not path.exists():
        return False
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    for line in lines:
        if f'"{collection}"' not in line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("collection") == collection and not rec.get("note") and "error" not in rec:
            return True
    return False


def day_dir(root, when):
    return Path(root) / when.strftime("%Y-%m-%d")


def switch_dir_name(address):
    """The folder (or file) name for a switch: its address, with anything a path can't hold turned into _."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", address.strip())


ADDRESS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:_-]*$")


def valid_address(address):
    """Can this be a switch on the list? An IP address or host name (a :port is fine), and never something whose
    folder name would be empty, "." or ".." (the import and the website's switch list both check with this)."""
    address = address if isinstance(address, str) else ""
    return (bool(ADDRESS.match(address)) and ".." not in address
            and switch_dir_name(address) not in ("", ".", ".."))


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


def boot_time():
    """When this computer last started (seconds since the epoch), or None where we don't check (not Windows)."""
    if sys.platform != "win32":
        return None
    import ctypes
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetTickCount64.restype = ctypes.c_ulonglong
    return time.time() - kernel32.GetTickCount64() / 1000.0


LOCK_MAX_AGE = 24 * 3600                   # no run takes a day; an older lock is left over


def _lock_holder_alive(path):
    try:
        text = path.read_text(encoding="utf-8").strip()
        mtime = path.stat().st_mtime
    except OSError:
        return False                       # gone already
    # Windows reuses PIDs soon after a restart, so a lock from before the last boot is stale whatever its PID says.
    booted = boot_time()
    if time.time() - mtime > LOCK_MAX_AGE or (booted is not None and mtime < booted - 5):
        return False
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
_WORD = re.compile(r'"[^"]*"\S*|\S+')                 # a quoted value ("DELL COMM2") is one word
_TOKEN = r'(?:"[^"]*"\S*|\S+)'
_HSRP_LIKE = ("standby", "glbp", "vrrp")
_PROT = re.compile(r"^(auth|priv)-prot$", re.I)              # Aruba: auth-prot sha SECRET, priv-prot AES SECRET
_PROTO_KEY = re.compile(r"^(auth|priv)-(md5|sha|des|3des|aes)\S*$", re.I)   # Dell: auth-sha-key SECRET, priv-des X
_MGMT_USER = re.compile(r"^(\s*mgmt-user\s+\S+\s+\S+\s+)(?!<removed>)\S.*$", re.I)   # Aruba: mgmt-user NAME ROLE HASH
_SNMP_HOST = re.compile(r"(\bsnmp-server\s+host\s+\S+\s+(?:(?:informs|traps)\s+)?(?:version\s+\S+\s+)?"
                        r"(?:(?:auth|noauth|priv)\s+)?)(?!<removed>)" + _TOKEN, re.I)
_SNMP_USER = re.compile(r"^\s*snmp-server\s+user\b", re.I)
_SNMP_USER_RULES = [
    (re.compile(r"(?<!\S)0x[0-9a-f]+(?!\S)", re.I), REMOVED),              # NX-OS localized keys: any 0x... value
    (re.compile(r"\b(auth\s+(?!<removed>)\S+\s+)(?!<removed>)" + _TOKEN, re.I), r"\1" + REMOVED),
    (re.compile(r"\b(priv\s+(?!<removed>)\S+\s+(?:\d+\s+)?)(?!<removed>)" + _TOKEN, re.I), r"\1" + REMOVED),
]


def _hsrp_authentication(texts, i):
    """Is texts[i] ("authentication") HSRP/GLBP/VRRP's, whose next word (or the word after "text") is the key?
    IOS: standby [N] authentication [text] KEY. NX-OS, inside hsrp N / vrrp N: authentication text KEY. The md5
    forms (authentication md5 key-string KEY) are handled by md5 and key-string themselves."""
    before = [t.lower() for t in texts[max(0, i - 2):i]]
    return (bool(before) and before[-1] in _HSRP_LIKE) or (len(before) == 2 and before[0] in _HSRP_LIKE
                                                           and before[1].isdigit())


def _mask_line(line):
    words = list(_WORD.finditer(line))
    texts = [w.group(0) for w in words]
    n = len(texts)
    masked = {}                                         # secret word index -> first word index to replace
    for i, word in enumerate(texts):
        if (word.lower() == "encrypted" and 0 < i < n - 1 and texts[i + 1] != REMOVED
                and texts[i + 1].lower() not in ("privilege", "level")):
            masked[i + 1] = i + 1                       # Dell: password encrypted HASH, key encrypted SECRET
        if i in masked:
            continue
        lower = word.lower()
        j = i + 1
        if j >= n:
            continue
        if lower == "authentication":
            nxt = texts[j].lower()
            if nxt == "text" and j + 1 < n:
                masked.setdefault(j + 1, j + 1)        # authentication text KEY (IOS and NX-OS)
            elif nxt != "md5" and _hsrp_authentication(texts, i):
                masked.setdefault(j, j)                 # standby 1 authentication KEY
            continue
        if _PROT.match(word):
            if j + 1 < n:
                masked.setdefault(j + 1, j + 1)        # auth-prot sha KEY
            continue
        if _PROTO_KEY.match(word):
            masked.setdefault(j, j)                     # auth-sha-key KEY, priv-des KEY
            continue
        if not _SECRET_WORDS.match(word):
            continue
        keep_type = False
        first = None
        if _SECRET_WORDS.match(texts[j]) and j + 1 < n:
            continue                                    # md5 key-string 7 KEY: key-string names the secret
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
    """Every secret in a running-config (Cisco IOS and NX-OS, Dell PowerConnect, Aruba) becomes <removed>. Errs on
    the side of masking: after a secret word the next word goes, unless it's a known structural word."""
    lines = []
    for line in config_text.split("\n"):
        line = _mask_line(line)
        line = _MGMT_USER.sub(lambda m: m.group(1) + REMOVED, line)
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


def prune_once_a_day(server_dir, root, now):
    """Prune, but only in the first run of the day (whichever collection that is), so it still happens with nightly
    turned off. The day it last ran is kept in <data>/server/pruned.txt. Returns what prune removed, or None."""
    marker = Path(server_dir) / "pruned.txt"
    today = now.strftime("%Y-%m-%d")
    try:
        if marker.read_text(encoding="utf-8").strip() == today:
            return None
    except OSError:
        pass
    _atomic_write(marker, today)            # first, so a prune that fails isn't retried by every run today
    return prune(root, now)
