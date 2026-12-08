"""
The server's scheduled tasks in Windows Task Scheduler, one per collection, named "Port Analyzer server - <name>".

Only setup.ps1 creates them (with the account's password, which Task Scheduler needs so the task can open that
account's Credential Manager). The settings page uses sync(), which only ever /Changes existing tasks: it turns them
on or off and moves their times, and never needs or touches the stored password.
"""

import csv
import io
import subprocess

from .store import COLLECTIONS

TASK_PREFIX = "Port Analyzer server - "
NOT_SET_UP = "not set up: run SetupServer.bat"


def _schtasks(args):
    """Run schtasks with these arguments. Returns (exit code, its output)."""
    import os
    flags = {"creationflags": 0x08000000} if os.name == "nt" else {}      # no console window flashing up
    r = subprocess.run(["schtasks", *args], capture_output=True, text=True, timeout=30, **flags)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def task_name(collection):
    return TASK_PREFIX + collection


def command_line(collection, app_dir, python):
    """What the task runs: from the app folder (Task Scheduler starts in System32), with both paths quoted so
    spaces in them are fine. cmd /c strips the outermost pair of quotes, hence the doubled ones."""
    return f'cmd /c "cd /d "{app_dir}" && "{python}" -m server collect {collection}"'


def definition(collection, settings, app_dir, python):
    """The `schtasks /Create /F` arguments for one collection (setup.ps1 adds /RP)."""
    c = settings["collections"][collection]
    if collection in ("status", "macs"):
        when = ["/SC", "MINUTE", "/MO", str(c["every"])]
    elif collection == "nightly":
        when = ["/SC", "DAILY", "/ST", c["at"]]
    else:
        when = ["/SC", "WEEKLY", "/D", c["day"], "/ST", c["at"]]
    args = ["/Create", "/F", "/TN", task_name(collection), *when, "/TR", command_line(collection, app_dir, python)]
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


def sync(store, run=_schtasks):
    """Make the existing tasks match the settings. Returns a line per collection saying what was done."""
    settings = store.settings()
    done = []
    for name in COLLECTIONS:
        c = settings["collections"][name]
        tn = task_name(name)
        steps = [["/Change", "/TN", tn, "/ENABLE" if c["on"] else "/DISABLE"]]
        if name in ("status", "macs"):
            steps.append(["/Change", "/TN", tn, "/RI", str(c["every"])])
        else:
            steps.append(["/Change", "/TN", tn, "/ST", c["at"]])
        for args in steps:
            try:
                code, text = run(args)
            except (OSError, subprocess.SubprocessError) as exc:
                code, text = 1, str(exc)
            if code != 0:
                done.append(f"{name}: {NOT_SET_UP}" if _missing(text) else f"{name}: Task Scheduler said: {text.strip()}")
                break
        else:
            when = f"every {c['every']} min" if name in ("status", "macs") else f"at {c['at']}"
            done.append(f"{name}: {'on' if c['on'] else 'off'}, {when}")
    return done
