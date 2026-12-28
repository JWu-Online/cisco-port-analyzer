"""
The server's web pages, served by IIS (HttpPlatformHandler runs waitress on the port it hands over).

Who may open them is IIS's job (Windows Authentication, allowed for the team's group). This app only needs the
signed-in user's name, for the settings log: IIS forwards the user's Windows token in the X-IIS-WindowsAuthToken
header, and a request without one did not come through IIS, so it gets 403.

The pages only read the log folders. The Collections and Server settings pages change the settings and the
scheduled tasks; their POSTs take JSON only (415 otherwise), like the PC app.

    python -m server web --dev      on 127.0.0.1, PA_PORT (default 5001), signed in as DEV\\tester
"""

import copy
import json
import os
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

from flask import Flask, abort, g, jsonify, render_template, request

import switches as sw

from . import changes, logins, tasks
from .store import (COLLECTIONS, SWITCH_FIELDS, hours_text, log_setting_change, start_allowed, switch_dir_name,
                    valid_address)

APP_DIR = Path(__file__).resolve().parent.parent
DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TIME = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
WEEKDAYS = ("MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN")
DAYS_PER_PAGE = 30
SKIPPED = "skipped: previous run"   # collect.run's note for an overlap starts with this
LOGIN_LABELS = [("cli_username", "Switch login username"), ("cli_password", "Switch login password"),
                ("cli_secret", "Enable secret"), ("snmp_community", "SNMP community"),
                ("snmp_auth_password", "SNMPv3 authentication password"),
                ("snmp_priv_password", "SNMPv3 privacy password")]
COLLECTION_INFO = {"status": "Port states, errors, uptime and CPU over SNMP",
                   "macs": "MAC tables, ARP and neighbors over SNMP",
                   "nightly": "The daily snapshot over SNMP: port docs, neighbors, VLANs, hardware; then what changed",
                   "inactive": "The Port Analyzer's inactive-ports check over SNMP",
                   "config": "Logs in to every switch (telnet/SSH) to copy its configuration."}


# ---------------------------------------------------------------------------
# Who is signed in
# ---------------------------------------------------------------------------
def iis_user(req):
    """DOMAIN\\user from the Windows token IIS forwards, or None (no token, or it can't be read)."""
    token = req.headers.get("X-IIS-WindowsAuthToken")
    if not token:
        return None
    try:
        handle = int(token, 16)
    except ValueError:
        return None
    try:
        import win32api
        import win32security
    except ImportError:
        return None
    try:
        sid = win32security.GetTokenInformation(handle, win32security.TokenUser)[0]
        name, domain, _kind = win32security.LookupAccountSid(None, sid)
        return f"{domain}\\{name}"
    except Exception:          # noqa: BLE001 - pywintypes.error and friends: not a token we can read
        return None
    finally:
        try:
            win32api.CloseHandle(handle)
        except Exception:      # noqa: BLE001
            pass


def dev_user(req):
    return "DEV\\tester"


# ---------------------------------------------------------------------------
# Reading the log folders (nothing outside the log root, ever)
# ---------------------------------------------------------------------------
def _inside(root, path):
    """The resolved path, if it's inside the resolved log root; else 404."""
    base = Path(root).resolve()
    p = Path(path).resolve()
    if p != base and base not in p.parents:
        abort(404)
    return p


def _read_jsonl(path):
    out = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    out.append(rec)
    except OSError:
        pass
    return out


def _read_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _days(root):
    root = Path(root)
    if not root.is_dir():
        return []
    return sorted((p.name for p in root.iterdir() if p.is_dir() and DAY.match(p.name)), reverse=True)


def _last_days(n=7):
    today = datetime.now().date()
    return [(today - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(n)]


def _size(path):
    path = Path(path)
    if path.is_file():
        return path.stat().st_size
    total = 0
    for folder, _dirs, files in os.walk(str(path)):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(folder, f))
            except OSError:
                pass
    return total


def human_size(n):
    if n is None:
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return ""


def _plural(n, word, many=None):
    return f"{n} {word if n == 1 else (many or word + 's')}"


def _run_line(rec):
    """One run in words."""
    if rec.get("error"):
        return "couldn't run: " + str(rec["error"])
    if rec.get("note"):
        return str(rec["note"])
    return f"{rec.get('ok', 0)} ok, {rec.get('failed', 0)} failed, {rec.get('skipped', 0)} skipped"


def _day_summary(root, day):
    """Change count and, per collection, how its runs went."""
    folder = Path(root) / day
    changed = _read_json(folder / "nightly" / "changes.json", None)
    if changed is None:
        change_text = ""
    elif changed:
        change_text = _plural(len(changed), "switch", "switches") + " changed"
    else:
        change_text = "no changes"
    per = {name: {"runs": 0, "failed": 0, "skips": 0, "errors": 0} for name in COLLECTIONS}
    for rec in _read_jsonl(folder / "runs.jsonl"):
        p = per.get(rec.get("collection"))
        if p is None:
            continue
        if rec.get("error"):
            p["errors"] += 1
        elif str(rec.get("note", "")).startswith(SKIPPED):
            p["skips"] += 1
        elif not rec.get("note"):
            p["runs"] += 1
            p["failed"] += int(rec.get("failed") or 0)
    return {"day": day, "changes": change_text, "changed": bool(changed),
            "runs": [dict(name=name, **per[name]) for name in COLLECTIONS]}


def _snapshot(root, day, address):
    """The good nightly snapshot folder of this switch on this day, or None."""
    folder = _inside(root, Path(root) / day / "nightly" / switch_dir_name(address))
    return folder if (folder / "meta.json").is_file() else None


def _timeline(root, address, days):
    """Per day (newest first): 24 hour cells from the status runs, and the checks in words. Status runs once a
    business day, so the error counters are compared with the switch's previous sample, from an earlier day."""
    out = []
    marker = '"address": ' + json.dumps(address, ensure_ascii=False)
    last = None
    for day in reversed(days):
        folder = _inside(root, Path(root) / day)
        hours = [{"hour": h, "answered": 0, "missed": 0, "errors": 0} for h in range(24)]
        checks = answered = rose = 0
        for rec in _read_jsonl(folder / "runs.jsonl"):
            if rec.get("collection") != "status" or rec.get("note") or rec.get("error"):
                continue
            mine = [s for s in rec.get("switches") or [] if s.get("address") == address]
            if not mine:
                continue
            try:
                hour = int(str(rec.get("started", ""))[11:13])
            except ValueError:
                continue
            checks += 1
            if mine[0].get("status") == "ok":
                answered += 1
                hours[hour]["answered"] += 1
            else:
                hours[hour]["missed"] += 1
        try:
            with open(folder / "status" / "status.jsonl", encoding="utf-8") as f:
                for line in f:
                    if marker not in line[:200]:          # cheap test first: the file holds every switch
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if rec.get("address") != address:
                        continue
                    errs = sum(int(p.get("in_err") or 0) + int(p.get("out_err") or 0)
                               for p in (rec.get("ports") or {}).values() if isinstance(p, dict))
                    if last is not None and errs > last:
                        try:
                            hours[int(str(rec.get("time", ""))[11:13])]["errors"] += errs - last
                        except (ValueError, IndexError):
                            pass
                        rose += errs - last
                    last = errs
        except OSError:
            pass
        for h in hours:
            if h["answered"] and not h["missed"]:
                h["state"] = "up"
            elif h["missed"] and not h["answered"]:
                h["state"] = "down"
            elif h["missed"]:
                h["state"] = "some"
            else:
                h["state"] = "none"
        if checks:
            words = f"{answered} of {_plural(checks, 'check')} answered"
            if rose:
                words += f", errors rose by {rose}"
        else:
            words = "no status checks"
        out.insert(0, {"day": day, "hours": hours, "words": words})
    return out


def _change_lines(d):
    """changes.md's section for one switch, without its heading."""
    return [l for l in changes._section(d)[1:] if l.strip()]


# ---------------------------------------------------------------------------
# Checking what the pages send
# ---------------------------------------------------------------------------
def _bad(why):
    return jsonify({"ok": False, "error": why}), 400


def _clean_collection_change(payload, settings):
    """The new settings for one collection from the POST, or an error string. Every start time must fall inside the
    business hours, and inactive's day must be a business day: the rule is one run a day, weekdays, 9 to 5."""
    current, hours = settings["collections"], settings["hours"]
    if not isinstance(payload, dict):
        return None, None, "Send {name, on, at, day}."
    name = payload.get("name")
    if name not in COLLECTIONS:
        return None, None, "Unknown collection."
    allowed = {"name", "on", "at"} | ({"day"} if name == "inactive" else set())
    extra = set(payload) - allowed
    if extra:
        return None, None, f"{name} has no {', '.join(sorted(extra))}."
    new = dict(current[name])
    if "on" in payload:
        if not isinstance(payload["on"], bool):
            return None, None, "on must be true or false."
        new["on"] = payload["on"]
    if "at" in payload:
        if not isinstance(payload["at"], str) or not TIME.match(payload["at"]):
            return None, None, "The time must be HH:MM."
        if not start_allowed(hours, payload["at"]):
            return None, None, f"The time must be inside business hours ({hours_text(hours)})."
        new["at"] = payload["at"]
    if "day" in payload:
        if payload["day"] not in hours["days"]:
            return None, None, "The day must be a business day: " + ", ".join(hours["days"]) + "."
        new["day"] = payload["day"]
    return name, new, None


def _clean_switches(payload):
    """(rows, None) or (None, why). Rows with an empty address are dropped; an empty list is refused."""
    if not isinstance(payload, list):
        return None, "Send the switch list as a list of rows."
    out, seen = [], set()
    for n, row in enumerate(payload, 1):
        if not isinstance(row, dict):
            return None, f"Row {n} isn't a switch."
        address = str(row.get("address") or "").strip()
        if not address:
            continue
        if not valid_address(address):
            return None, f"Row {n}: {address!r} isn't an address or host name."
        vtype = sw.clean_type(str(row.get("type") or ""))
        if not vtype:
            return None, f"Row {n} ({address}): pick a switch type."
        protocol = sw.clean_protocol(str(row.get("protocol") or "telnet"))
        if not protocol:
            return None, f"Row {n} ({address}): connection must be SSH or Telnet."
        if address.lower() in seen:
            return None, f"{address} is listed twice. Remove one of them."
        seen.add(address.lower())
        out.append({"address": address, "type": vtype, "protocol": protocol,
                    "building": str(row.get("building") or "").strip(),
                    "location": str(row.get("location") or "").strip(),
                    "name": " ".join(str(row.get("name") or "").split())[:80]})
    if not out:
        return None, "The list would be empty. Nothing was saved."
    return out, None


# ---------------------------------------------------------------------------
# The app
# ---------------------------------------------------------------------------
def create_app(store, run_tasks=tasks._schtasks, user_fn=None):
    app = Flask(__name__, template_folder=str(Path(__file__).resolve().parent / "templates"),
                static_folder=str(APP_DIR / "src" / "static"), static_url_path="/static")
    user_fn = user_fn or iis_user

    @app.before_request
    def signed_in():
        user = user_fn(request)
        if not user:
            abort(403)
        g.user = user
        if request.method == "POST" and not request.is_json:
            abort(415)

    @app.context_processor
    def common():
        return {"user": g.get("user", ""), "page": request.endpoint}

    def root():
        return store.log_root()

    def on_list(address):
        """The switch row for an address exactly on the list; else 404."""
        for row in store.switches():
            if row["address"] == address and switch_dir_name(address) not in ("", ".", ".."):
                return row
        abort(404)

    def check_day(day):
        if not DAY.match(day or ""):
            abort(404)
        try:
            datetime.strptime(day, "%Y-%m-%d")
        except ValueError:
            abort(404)
        return day

    def collections_view():
        settings = store.settings()
        state = tasks.status(run_tasks)
        days = _last_days(7)
        runs = {d: _read_jsonl(_inside(root(), root() / d) / "runs.jsonl") for d in days}
        rows = []
        for name in COLLECTIONS:
            mine = [r for d in reversed(days) for r in runs[d] if r.get("collection") == name]
            last = mine[-1] if mine else None
            done = [r for r in mine if not r.get("note") and not r.get("error") and "seconds" in r]
            sizes = [_size(root() / d / name) for d in days if (root() / d / name).exists()]
            rows.append({"name": name, "info": COLLECTION_INFO[name], "settings": settings["collections"][name],
                         "task": state[name],
                         "last": (last.get("started") or last.get("time") or "") if last else "",
                         "last_words": _run_line(last) if last else "no runs in the last 7 days",
                         "seconds": f"{float(done[-1]['seconds']):.1f} s" if done else "-",
                         "disk": human_size(int(sum(sizes) / len(sizes))) if sizes else "-",
                         "disk_days": len(sizes),
                         "skips": sum(1 for r in mine if str(r.get("note", "")).startswith(SKIPPED))})
        return rows

    @app.get("/")
    def days_page():
        all_days = _days(root())
        before = request.args.get("before", "")
        if before:
            check_day(before)
            all_days = [d for d in all_days if d < before]
        shown = all_days[:DAYS_PER_PAGE]
        older = shown[-1] if len(all_days) > DAYS_PER_PAGE else ""
        return render_template("days.html", days=[_day_summary(root(), d) for d in shown], older=older,
                               collections=list(COLLECTIONS), switches=store.switches())

    @app.get("/day/<day>")
    def day_page(day):
        check_day(day)
        folder = _inside(root(), root() / day)
        if not folder.is_dir():
            abort(404)
        try:
            md = (folder / "nightly" / "changes.md").read_text(encoding="utf-8")
        except OSError:
            md = ""
        known = {r["address"] for r in store.switches()}
        changed = [{"address": d.get("address", ""), "name": d.get("name", ""), "linked": d.get("address") in known}
                   for d in _read_json(folder / "nightly" / "changes.json", []) if isinstance(d, dict)]
        runs = [{"collection": r.get("collection", "?"), "started": r.get("started") or r.get("time") or "",
                 "seconds": r.get("seconds"), "words": _run_line(r), "failed": int(r.get("failed") or 0),
                 "problem": bool(r.get("error") or r.get("failed")),
                 "why": [s for s in r.get("switches") or [] if s.get("status") in ("failed", "skipped")]}
                for r in _read_jsonl(folder / "runs.jsonl")]
        return render_template("day.html", day=day, changes_md=md, changed=changed, runs=runs)

    @app.get("/switch/<address>")
    def switch_page(address):
        row = on_list(address)
        snaps = []
        history = []
        for day in _days(root()):
            folder = _snapshot(root(), day, address)
            if folder:
                meta = _read_json(folder / "meta.json", {})
                snaps.append({"day": day, "when": meta.get("when", ""), "type": meta.get("type", ""),
                              "uptime": meta.get("uptime_seconds")})
            for d in _read_json(_inside(root(), root() / day / "nightly") / "changes.json", []):
                if isinstance(d, dict) and d.get("address") == address:
                    history.append({"day": day, "lines": _change_lines(d)})
        for i, s in enumerate(snaps):
            s["previous"] = snaps[i + 1]["day"] if i + 1 < len(snaps) else ""
        return render_template("switch.html", sw=row, snaps=snaps, history=history,
                               timeline=_timeline(root(), address, _last_days(7)))

    @app.get("/compare/<address>")
    def compare_page(address):
        row = on_list(address)
        days = [d for d in _days(root()) if _snapshot(root(), d, address)]
        frm, to = request.args.get("from"), request.args.get("to")
        result = None
        if frm is not None or to is not None:
            check_day(frm or "")
            check_day(to or "")
            old, new = _snapshot(root(), frm, address), _snapshot(root(), to, address)
            if not (old and new):
                abort(404)
            result = changes.diff_switch(old, new,
                                         config_on=bool(store.settings()["collections"]["config"]["on"]))
        else:
            to = days[0] if days else ""
            frm = days[1] if len(days) > 1 else to
        return render_template("compare.html", sw=row, days=days, frm=frm, to=to, d=result,
                               port_line=changes._port_line)

    @app.get("/collections")
    def collections_page():
        hours = store.settings()["hours"]
        return render_template("collections.html", rows=collections_view(), weekdays=list(hours["days"]),
                               hours=hours, hours_words=hours_text(hours))

    @app.post("/api/collections")
    def set_collection():
        old = copy.deepcopy(store.settings())
        name, new, why = _clean_collection_change(request.get_json(silent=True), old)
        if why:
            return _bad(why)
        settings = copy.deepcopy(old)
        settings["collections"][name] = new
        store.save_settings(settings)
        report = tasks.sync_report(store, run_tasks, old_settings=old)
        failed = [e for e in report if not e["ok"]]
        if failed:
            # Task Scheduler didn't take it (the task isn't set up, or this account may not change it): put the
            # settings back so they never say something the task doesn't do, and undo any step that went through.
            store.save_settings(old)
            if any(e["applied"] for e in failed):
                tasks.sync_report(store, run_tasks, old_settings=settings)
            return jsonify({"ok": False, "error": "; ".join(e["text"].rstrip(".") for e in failed) +
                            ". The settings were left as they were."}), 502
        said = [e["text"] for e in report]
        now = datetime.now()
        for key in new:
            if new[key] != old["collections"][name].get(key):
                log_setting_change(root(), g.user, f"{name}.{key}", old["collections"][name].get(key), new[key], now)
        note = ""
        if new.get("day") != old["collections"][name].get("day"):
            note = "The new day applies when the scheduled tasks are set up again (server\\SetupServer.bat)."
        row = [r for r in collections_view() if r["name"] == name][0]
        return jsonify({"ok": True, "said": said, "note": note,
                        "collection": {"name": name, **row["settings"], "task": row["task"]}})

    @app.get("/settings")
    def settings_page():
        try:
            have = logins.saved()
        except Exception:          # noqa: BLE001 - no keyring: say we can't tell, never guess
            have = {}
        login_rows = [{"label": label, "saved": have.get(name)} for name, label in LOGIN_LABELS]
        return render_template("settings.html", switches=store.switches(), fields=SWITCH_FIELDS,
                               types=[[k, v] for k, v in sw.TYPES.items()], log_root=str(root()),
                               logins=login_rows)

    @app.post("/api/switches")
    def set_switches():
        rows, why = _clean_switches(request.get_json(silent=True))
        if why:
            return _bad(why)
        old = [r["address"] for r in store.switches()]
        store.save_switches(rows)
        log_setting_change(root(), g.user, "switches", old, [r["address"] for r in rows], datetime.now())
        return jsonify({"ok": True, "switches": rows})

    return app


# ---------------------------------------------------------------------------
# Running it
# ---------------------------------------------------------------------------
def listen_port(dev, env=None):
    env = os.environ if env is None else env
    if dev:
        return int(env.get("PA_PORT") or 5001)
    port = env.get("HTTP_PLATFORM_PORT")
    if not port:
        raise SystemExit("No HTTP_PLATFORM_PORT: IIS (HttpPlatformHandler) starts the pages. "
                         "To try them on this computer, use: python -m server web --dev")
    return int(port)


def serve(store, dev):
    import waitress
    port = listen_port(dev)
    app = create_app(store, user_fn=dev_user if dev else None)
    if dev:
        print(f"Server pages (dev, signed in as {dev_user(None)}): http://127.0.0.1:{port}/")
    sys.stdout.flush()
    waitress.serve(app, host="127.0.0.1", port=port, threads=8)
