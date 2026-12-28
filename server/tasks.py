"""
The server's scheduled tasks in Windows Task Scheduler, one per collection, named "Port Analyzer server - <name>".

Only setup.ps1 creates them (with the account's password, which Task Scheduler needs so the task can open that
account's Credential Manager). The settings page uses sync(), which only ever /Changes existing tasks: it turns them
on or off and moves their times, and never needs or touches the stored password.
"""

import csv
import io
import subprocess
from pathlib import Path

from .store import COLLECTIONS

TASK_PREFIX = "Port Analyzer server - "
NOT_SET_UP = "not set up: run server\\SetupServer.bat"
# The config task was added after servers were already set up; only SetupServer.bat (it has the account's password)
# can create a task, so an older server needs it run again.
CONFIG_NOT_SET_UP = ("The config backup task isn't set up on this server yet. Run server\\SetupServer.bat again "
                     "(as administrator) to add it.")


def _schtasks(args):
    """Run schtasks with these arguments. Returns (exit code, its output)."""
    import os
    flags = {"creationflags": 0x08000000} if os.name == "nt" else {}      # no console window flashing up
    # stdin: nothing. If schtasks ever asks for a password it gets end-of-input and fails at once, instead of
    # waiting 30 s on a prompt nobody can see.
    r = subprocess.run(["schtasks", *args], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL,
                       **flags)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def task_name(collection):
    return TASK_PREFIX + collection


def command_line(collection, app_dir):
    """What the task runs: ServerTask.bat in the server folder (it goes to the app folder and finds the app's Python), so the
    only path in it is the one quoted bat path, short enough for Task Scheduler's 261 character limit."""
    return f'"{Path(app_dir) / "server" / "ServerTask.bat"}" {collection}'


def definition(collection, settings, app_dir, python=None):
    """The `schtasks /Create /F` arguments for one collection (setup.ps1 adds /RP)."""
    c = settings["collections"][collection]
    # Once a day on the business days only (inactive: once a week, on its day), at its start time.
    days = c["day"] if collection == "inactive" else ",".join(settings["hours"]["days"])
    when = ["/SC", "WEEKLY", "/D", days, "/ST", c["at"]]
    args = ["/Create", "/F", "/TN", task_name(collection), *when, "/TR", command_line(collection, app_dir)]
    if settings.get("run_as"):
        args += ["/RU", settings["run_as"]]
    return args


def status(run=_schtasks):
    """{collection: {"exists", "enabled", "last_run", "last_result"}} from Task Scheduler."""
    out = {}
    for name in COLLECTIONS:
        info = {"exists": False, "enabled": False, "last_run": "", "last_result": ""}
        try:
            code, text = run(["/Query", "/TN", task_name(name), "/FO", "CSV", "/V"])
        except (OSError, subprocess.SubprocessError):
            code, text = 1, ""
        if code == 0:
            for row in csv.DictReader(io.StringIO(text)):
                if (row.get("TaskName") or "").endswith(task_name(name)):
                    info = {"exists": True,
                            "enabled": (row.get("Scheduled Task State") or "").strip().lower() != "disabled",
                            "last_run": row.get("Last Run Time") or "", "last_result": row.get("Last Result") or ""}
                    break
        out[name] = info
    return out


def _missing(text):
    t = text.lower()
    return "cannot find" in t or "does not exist" in t


def _differs(name, old, new):
    return any(old.get(k) != new.get(k) for k in ("on", "at"))


def sync_report(store, run=_schtasks, old_settings=None):
    """Make the existing tasks match the settings. With old_settings (what they were before this save) only the
    collections that changed are touched; without, every collection is. Returns one entry per collection touched:
    {"collection", "ok" (Task Scheduler took every step), "applied" (how many steps it took), "text" (in words)}."""
    settings = store.settings()
    report = []
    for name in COLLECTIONS:
        c = settings["collections"][name]
        old = (old_settings or {}).get("collections", {}).get(name)
        if old is not None and not _differs(name, old, c):
            continue
        tn = task_name(name)
        steps = []
        if old is None or old.get("on") != c["on"]:
            steps.append(["/Change", "/TN", tn, "/ENABLE" if c["on"] else "/DISABLE"])
        if old is None or old.get("at") != c["at"]:
            steps.append(["/Change", "/TN", tn, "/ST", c["at"]])
        entry = {"collection": name, "ok": True, "applied": 0, "text": ""}
        for args in steps:
            try:
                code, text = run(args)
            except (OSError, subprocess.SubprocessError) as exc:
                code, text = 1, str(exc)
            if code != 0:
                entry["ok"] = False
                if _missing(text):
                    entry["text"] = CONFIG_NOT_SET_UP if name == "config" else f"{name}: {NOT_SET_UP}"
                else:
                    entry["text"] = f"{name}: Task Scheduler said: {text.strip()}"
                break
            entry["applied"] += 1
        else:
            when = f"at {c['at']}" + (f" on {c['day']}" if name == "inactive" else " on business days")
            entry["text"] = f"{name}: {'on' if c['on'] else 'off'}, {when}"
        report.append(entry)
    return report


def sync(store, run=_schtasks, old_settings=None):
    """sync_report as one line per collection touched (for the command line and setup)."""
    return [entry["text"] for entry in sync_report(store, run, old_settings)]
