"""
Switch Multitool - local web app.

Run it with RunAnalyzer.bat (Windows) or tools/start.sh (Mac/Linux), or:  python src/app.py
It only listens on this computer (127.0.0.1); nobody else on the network can reach it.
Passwords are kept in memory for the run and never written to disk.
"""

import csv
import json
import os
import re
import shutil
import socket
import sys
import threading
import time
import webbrowser
from datetime import datetime
from pathlib import Path

from flask import Flask, Response, abort, jsonify, render_template, request

import analyzer
import configchange
import configcompare
import dellread
import features
import lldp
import aps
import moveswitch
import network
import portcopy
import portdesc
import portdocs
import replaceswitch
import report
import switches as sw
import snmpwalk
import topobook
import topology
import tracker
import tracker_demo
import voicevlan

APP_DIR = Path(__file__).resolve().parent.parent       # the main folder: data/ is there, this file is in src/
DATA_DIR = Path(os.environ.get("PA_DATA_DIR", APP_DIR / "data"))
REPORTS_DIR = DATA_DIR / "reports"
DEBUG_DIR = DATA_DIR / "debug"
SWITCHES_FILE = DATA_DIR / "switches.csv"
SETTINGS_FILE = DATA_DIR / "settings.json"
TOPOLOGY_DIR = DATA_DIR / "topology"
DOCS_DIR = DATA_DIR / "docs"
NETWORK_DIR = DATA_DIR / "network"
LLDP_DIR = DATA_DIR / "lldp"
APS_DIR = DATA_DIR / "aps"
CONFIG_DIR = DATA_DIR / "config"
DESC_DIR = DATA_DIR / "descriptions"
MOVES_DIR = DATA_DIR / "moves"
REPLACE_DIR = DATA_DIR / "replacements"
VOICE_DIR = DATA_DIR / "voice"
TRACKER = tracker.Store(DATA_DIR)

READ_TABS = ("analyzer", "docs", "lldp", "network", "topology",    # the tabs with "Read with: SNMP / Log in (CLI)"
             "aps", "topologies", "descriptions", "voice")  # (these four: "cli" is "SNMP, then log in only where SNMP couldn't read")
DEFAULT_SETTINGS = {"months": 6, "default_protocol": "telnet", "parallel": 10, "timeout": 20,
                    "read_with": {tab: "snmp" for tab in READ_TABS},
                    "ap_prefixes": None,          # None: the Access points tab uses aps.DEFAULT_PREFIXES
                    "phone_prefixes": None}       # None: Voice VLAN check uses voicevlan.DEFAULT_PREFIXES
NO_SNMP_LOGIN = "Set up the SNMP login on the Device tracker tab first."
SWITCH_FIELDS = ["address", "type", "protocol", "building", "location", "name"]

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
PORT = int(os.environ.get("PA_PORT", "5000"))
job = analyzer.Job()
job_lock = threading.Lock()
docs_job = analyzer.Job()          # Port documentation runs separately from the port check
docs_lock = threading.Lock()
net_job = analyzer.Job()           # and so does the Network map
net_lock = threading.Lock()
lldp_job = analyzer.Job()          # and LLDP neighbors
lldp_lock = threading.Lock()
aps_job = analyzer.Job()           # and Access points
aps_lock = threading.Lock()
desc_job = analyzer.Job()          # and Port descriptions (its check; the updates run as a config job)
desc_lock = threading.Lock()
voice_job = analyzer.Job()         # and Voice VLAN check (the fixes run as a config job)
voice_lock = threading.Lock()
book_job = analyzer.Job()          # and All topologies (every switch's drawing in one PDF)
book_lock = threading.Lock()
config_job = configchange.Job()     # and Config change
config_lock = threading.Lock()
tracker_job = analyzer.Job()       # and the Device tracker's scan started from the page
tracker_lock = threading.Lock()


@app.before_request
def local_only():
    """Only answer this computer's browser, and only JSON for changes, so other
    websites can't drive the app through your browser."""
    host = (request.host or "").lower()
    if host not in (f"127.0.0.1:{PORT}", f"localhost:{PORT}"):
        abort(403)
    if request.method == "POST" and not request.is_json:
        abort(415)


THEME_TAGS = '<link rel="stylesheet" href="/static/theme.css"><script src="/static/theme.js"></script>'


@app.after_request
def add_theme(response):
    """The color theme (the Colors page) on every page, drawings saved long ago included. It's added here and not
    kept in a saved page, so a copy opened from a folder doesn't look for files that aren't there. Not on the
    every-switch book: that's a sheet of paper."""
    if response.mimetype == "text/html" and not request.path.startswith("/topology/all/"):
        response.set_data(response.get_data(as_text=True).replace("</head>", THEME_TAGS + "</head>", 1))
    return response


# ---------------------------------------------------------------------------
# Saved data (all in the data/ folder, which git ignores)
# ---------------------------------------------------------------------------
def load_settings():
    settings = dict(DEFAULT_SETTINGS)
    settings["read_with"] = dict(DEFAULT_SETTINGS["read_with"])
    if SETTINGS_FILE.exists():
        try:
            saved = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
            settings.update({k: v for k, v in saved.items() if k in DEFAULT_SETTINGS and k != "read_with"})
            chosen = saved.get("read_with")
            if isinstance(chosen, dict):          # (a settings file from before "read_with" simply has none)
                settings["read_with"].update({tab: chosen[tab] for tab in READ_TABS
                                              if chosen.get(tab) in ("snmp", "cli")})
        except (ValueError, AttributeError):
            pass
    return settings


def save_settings(settings):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    SETTINGS_FILE.write_text(json.dumps(settings, indent=2), encoding="utf-8")


def load_switches():
    if not SWITCHES_FILE.exists():
        return []
    with open(SWITCHES_FILE, newline="", encoding="utf-8-sig") as f:
        return [{k: (r.get(k) or "") for k in SWITCH_FIELDS} for r in csv.DictReader(f)]


def save_switches(rows):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with open(SWITCHES_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=SWITCH_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


switches_lock = threading.Lock()          # a run filling in names and you saving the list don't collide


def learn_from_switches(found):
    """{address: {"name": hostname, "location": SNMP location}} -> fill the switch list's EMPTY Name and Location
    fields with them. Never changes one you typed. Returns (names filled, locations filled)."""
    names = places = 0
    with switches_lock:
        rows = load_switches()
        for r in rows:
            seen = found.get(r["address"]) or {}
            name = " ".join(str(seen.get("name") or "").split())[:80]
            place = " ".join(str(seen.get("location") or "").split())[:120]
            if name and not r["name"] and name != r["address"]:
                r["name"] = name
                names += 1
            if place and not r["location"]:
                r["location"] = place
                places += 1
        if names or places:
            save_switches(rows)
    return names, places


def clean_switch_rows(rows, default_protocol):
    out, problems, seen = [], [], set()
    for n, row in enumerate(rows, 1):
        address = str(row.get("address", "")).strip()
        if not address:
            continue
        vtype = sw.clean_type(row.get("type"))
        protocol = sw.clean_protocol(row.get("protocol") or default_protocol)
        if not vtype:
            problems.append(f"Row {n} ({address}): pick a switch type.")
            continue
        if not protocol:
            problems.append(f"Row {n} ({address}): connection must be SSH or Telnet.")
            continue
        if address.lower() in seen:
            problems.append(f"{address} is listed twice. Remove one of them.")
            continue
        seen.add(address.lower())
        out.append({"address": address, "type": vtype, "protocol": protocol,
                    "building": str(row.get("building", "")).strip(),
                    "location": str(row.get("location", "")).strip(),
                    "name": " ".join(str(row.get("name") or "").split())[:80]})
    return out, problems


def logins_from(payload):
    main = sw.Login(str(payload.get("username", "")).strip(), str(payload.get("password", "")),
                    str(payload.get("secret", "")))
    ssh = main
    if payload.get("ssh_different"):
        ssh = sw.Login(str(payload.get("ssh_username", "")).strip(),
                       str(payload.get("ssh_password", "")), str(payload.get("ssh_secret", "")))
    return {"telnet": main, "ssh": ssh}


def read_choice(payload):
    """'cli' only when the page asked to log in; anything else (or nothing) reads over SNMP."""
    return "cli" if payload.get("read") == "cli" else "snmp"


def _snmp_for_run(payload):
    """(snmp, problems). For "Read with: SNMP": {"creds", "settings"} from the Device tracker's saved SNMP login and
    its settings (timeout, retries). Nothing typed on these tabs is ever used as an SNMP secret.
    For "Log in (CLI)": (None, []); the route checks the typed telnet/SSH login itself."""
    if read_choice(payload) == "cli":
        return None, []
    settings = TRACKER.settings()
    try:
        creds = tracker.credentials(settings)
    except Exception as exc:                                    # noqa: BLE001 - Credential Manager trouble
        return None, [NO_SNMP_LOGIN, f"(Couldn't read the saved SNMP login: {exc})"]
    if tracker.missing_login(creds):
        return None, [NO_SNMP_LOGIN]
    return {"creds": creds, "settings": settings}, []


def _snmp_login_saved():
    try:
        return not tracker.missing_login(tracker.credentials(TRACKER.settings()))
    except Exception:                                           # noqa: BLE001
        return False


def _cli_problems(payload, chosen, logins):
    """The typed telnet/SSH login is there for every protocol the chosen switches use."""
    problems = []
    used = {s["protocol"] for s in chosen}
    if "telnet" in used and not logins["telnet"].password:
        problems.append("Enter the password.")
    if "ssh" in used and not logins["ssh"].password:
        problems.append("Enter the SSH password." if payload.get("ssh_different") else "Enter the password.")
    return problems


def _read_setup(payload, chosen):
    """(snmp or None, logins, problems) for a run over the chosen switches."""
    if read_choice(payload) == "snmp":
        snmp, problems = _snmp_for_run(payload)
        return snmp, {}, problems
    logins = logins_from(payload)
    return None, logins, _cli_problems(payload, chosen, logins)


def remember_read(tab, choice, settings=None):
    """Save this tab's Read with choice, so the page picks it next time."""
    settings = settings or load_settings()
    settings["read_with"][tab] = choice
    save_settings(settings)
    return settings


def pick_switches(scope, all_switches):
    """'' = every switch, 'b:<building>' = one building, 's:<address>' = one switch."""
    if scope.startswith("b:"):
        b = scope[2:]
        return [s for s in all_switches if s["building"] == b], f"the switches in {b}"
    if scope.startswith("s:"):
        a = scope[2:]
        chosen = [s for s in all_switches if s["address"] == a]
        where = (chosen[0].get("name") or chosen[0]["location"]) if chosen else ""
        return chosen, f"{where} ({a})" if where else a
    return all_switches, f"every switch ({len(all_switches)})"


def report_path(name=None):
    if name:
        path = REPORTS_DIR / name
        return path if path.parent == REPORTS_DIR and path.exists() and path.suffix == ".json" else None
    files = sorted(REPORTS_DIR.glob("report-*.json")) if REPORTS_DIR.exists() else []
    return files[-1] if files else None


# ---------------------------------------------------------------------------
# Saved runs: listing and deleting what the tools saved (one at a time, or all of one kind)
# ---------------------------------------------------------------------------
SAVED = {   # kind: where it's saved and what its names look like. Nothing else in those folders is touched.
    "reports": {"dir": REPORTS_DIR, "name": r"report-\d{8}-\d{6}\.json"},
    "topology": {"dir": TOPOLOGY_DIR / "pages", "name": r"[\w.-]+-\d{8}-\d{6}\.html"},
    "topologies": {"dir": TOPOLOGY_DIR / "all", "name": r"\d{8}-\d{6}", "folder": True},
    "docs": {"dir": DOCS_DIR, "name": r"\d{8}-\d{6}", "folder": True},
    "lldp": {"dir": LLDP_DIR, "name": r"\d{8}-\d{6}", "folder": True},
    "aps": {"dir": APS_DIR, "name": r"\d{8}-\d{6}", "folder": True},
    "network": {"dir": NETWORK_DIR / "pages", "name": r"network-\d{8}-\d{6}\.html"},
    "config": {"dir": CONFIG_DIR, "name": r"\d{8}-\d{6}", "folder": True},
    "descriptions": {"dir": DESC_DIR, "name": r"\d{8}-\d{6}", "folder": True},
    "voice": {"dir": VOICE_DIR, "name": r"\d{8}-\d{6}", "folder": True},
    "moves": {"dir": MOVES_DIR, "name": r"\d{8}-\d{6}", "folder": True},
    "replacements": {"dir": REPLACE_DIR, "name": r"\d{8}-\d{6}", "folder": True},
    "tracker": {"dir": TRACKER.scans, "name": r"\d{8}-\d{6}", "folder": True},
}


def saved_items(kind):
    """Every saved run of one kind, sorted by name. A run of Port documentation or LLDP neighbors is a folder."""
    spec = SAVED[kind]
    if not spec["dir"].is_dir():
        return []
    found = []
    for path in spec["dir"].iterdir():
        if not re.fullmatch(spec["name"], path.name) or path.is_symlink():
            continue
        if spec.get("folder") and path.is_dir() and (path / "run.json").is_file():
            found.append(path)
        elif not spec.get("folder") and path.is_file():
            found.append(path)
    return sorted(found)


def _delete(path, folder):
    """Delete one saved run. '' when it's gone, or what went wrong (a CSV still open in Excel, say)."""
    try:
        shutil.rmtree(path) if folder else path.unlink()
        return ""
    except OSError as exc:
        return (f"Couldn't delete {path.name}: {exc.strerror or exc}. If it's open in another program "
                "(Excel, a browser), close it and try again.")


def delete_saved(kind, name):
    """(found, problem). `name` comes from the browser, so only a name in the list can be deleted."""
    if kind not in SAVED or not isinstance(name, str):
        return False, ""
    match = [p for p in saved_items(kind) if p.name == name]
    if not match:
        return False, ""
    return True, _delete(match[0], SAVED[kind].get("folder", False))


def report_list(limit=30):
    """The newest saved Port Analyzer reports: file, when, what was checked, months. Reads only their start."""
    out = []
    for path in reversed(saved_items("reports")[-limit:] if limit else saved_items("reports")):
        with open(path, encoding="utf-8") as f:
            head = f.read(2000)
        info = {"file": path.name, "created": "", "scope": "", "months": ""}
        for key in ("created", "scope"):
            m = re.search(r'"' + key + r'":\s*"((?:[^"\\]|\\.)*)"', head)
            if m:
                info[key] = json.loads(f'"{m.group(1)}"')
        m = re.search(r'"months":\s*([\d.]+)', head)
        info["months"] = m.group(1) if m else ""
        if not info["created"]:
            stamp = re.search(r"(\d{8})-(\d{4})", path.name)
            info["created"] = datetime.strptime(stamp.group(1) + stamp.group(2), "%Y%m%d%H%M").strftime(
                "%Y-%m-%d %H:%M") if stamp else path.stem
        out.append(info)
    return out


def parse_months(value):
    months = float(value)
    if not 0.5 <= months <= 120:
        raise ValueError
    return months


# ---------------------------------------------------------------------------
# Pages and API
# ---------------------------------------------------------------------------
@app.context_processor
def settings_menu():
    return {"settings": features.SETTINGS}          # for templates/_settings.html, the gear


@app.get("/")
def home():
    return render_template("home.html", app_name=features.NAME, groups=features.GROUPS)


@app.get("/colors")
def colors():
    return render_template("colors.html")


@app.get("/port-analyzer")
def index():
    return render_template("index.html")


@app.get("/api/state")
def state():
    latest = report_path()
    return jsonify({"settings": load_settings(), "switches": load_switches(),
                    "types": sw.TYPES, "models": sw.MODELS, "snmp_login": _snmp_login_saved(),
                    "latest_report": latest.name if latest else None, "job": job.snapshot(0)})


@app.post("/api/switches")
def set_switches():
    rows, problems = clean_switch_rows(request.json.get("switches", []), load_settings()["default_protocol"])
    if problems:
        return jsonify({"ok": False, "problems": problems}), 400
    with switches_lock:
        save_switches(rows)
    return jsonify({"ok": True, "switches": rows})


@app.post("/api/settings")
def set_settings():
    incoming = request.json or {}
    settings = load_settings()
    problems = []
    settings["default_protocol"] = sw.clean_protocol(incoming.get("default_protocol")) or "telnet"
    for key, label, low, high in (("parallel", "Switches at once", 1, 50),
                                  ("timeout", "Login timeout", 5, 120)):
        try:
            value = int(incoming.get(key, settings[key]))
            if not low <= value <= high:
                raise ValueError
            settings[key] = value
        except (TypeError, ValueError):
            problems.append(f"{label} must be a number from {low} to {high}.")
    if problems:
        return jsonify({"ok": False, "problems": problems}), 400
    save_settings(settings)
    return jsonify({"ok": True, "settings": settings})


@app.post("/api/run")
def run():
    global job
    payload = request.json or {}
    with job_lock:
        if job.state == "running":
            return jsonify({"ok": False, "problems": ["A check is already running."]}), 409
        problems = []
        try:
            months = parse_months(payload.get("months", 6))
        except (TypeError, ValueError):
            months = None
            problems.append("Months must be a number from 0.5 to 120.")
        chosen, label = pick_switches(str(payload.get("scope", "")), load_switches())
        if not chosen:
            problems.append("Add your switches first." if not load_switches() else "No switches match that choice.")
        snmp, logins, more = _read_setup(payload, chosen)
        problems = list(dict.fromkeys(problems + more))
        if problems:
            return jsonify({"ok": False, "problems": problems}), 400
        settings = load_settings()
        settings["months"] = months
        remember_read("analyzer", read_choice(payload), settings)
        job = analyzer.Job()
        threading.Thread(target=analyzer.run_job,
                         args=(job, chosen, logins, months, settings, REPORTS_DIR, DEBUG_DIR, label),
                         kwargs={"learn": learn_from_switches, "snmp": snmp}, daemon=True).start()
    return jsonify({"ok": True})


@app.post("/api/stop")
def stop():
    job.stop_requested.set()
    job.log("Stopping after the switches already in progress finish...", "warn")
    return jsonify({"ok": True})


@app.get("/api/job")
def job_status():
    return jsonify(job.snapshot(int(request.args.get("since", 0))))


@app.get("/api/reports")
def reports():
    return jsonify({"reports": report_list(), "total": len(saved_items("reports"))})


@app.post("/api/saved/delete")
def saved_delete():
    """Delete one saved run: {"kind": "reports"|"topology"|"docs"|"lldp"|"network", "name": its file or folder}."""
    payload = request.json or {}
    kind = str(payload.get("kind", ""))
    found, problem = delete_saved(kind, payload.get("name"))
    if not found:
        return jsonify({"ok": False, "problems": ["That one is already gone."]}), 404
    if problem:
        return jsonify({"ok": False, "problems": [problem]}), 409
    return jsonify({"ok": True, "left": len(saved_items(kind))})


@app.post("/api/saved/delete-all")
def saved_delete_all():
    """Delete every saved run of one kind. The page asks first; this also wants "confirm": true."""
    payload = request.json or {}
    kind = str(payload.get("kind", ""))
    if kind not in SAVED:
        abort(404)
    if payload.get("confirm") is not True:
        return jsonify({"ok": False, "problems": ["Say you're sure (confirm: true) to delete them all."]}), 400
    deleted, problems = 0, []
    for path in saved_items(kind):
        problem = _delete(path, SAVED[kind].get("folder", False))
        if problem:
            problems.append(problem)
        else:
            deleted += 1
    return jsonify({"ok": not problems, "deleted": deleted, "problems": problems}), (409 if problems else 200)


@app.get("/api/report")
def get_report():
    path = report_path(request.args.get("file"))
    if not path:
        return jsonify({"file": None})
    data = json.loads(path.read_text(encoding="utf-8"))
    data["file"] = path.name
    return jsonify(data)


@app.post("/api/excel")
def excel():
    payload = request.json or {}
    path = report_path(payload.get("file"))
    if not path:
        abort(404)
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = data["ports"]
    wanted = payload.get("rows")
    if isinstance(wanted, list):
        rows = [rows[i] for i in wanted if isinstance(i, int) and 0 <= i < len(rows)]
    addresses = payload.get("switches")
    summaries = data["switches"]
    if isinstance(addresses, list):
        summaries = [s for s in summaries if s["address"] in set(addresses)]
    body = report.excel_bytes(summaries, rows, data["months"], data.get("scope", ""))
    stamp = datetime.strptime(data["created"], "%Y-%m-%d %H:%M").strftime("%Y-%m-%d")
    name = f"ports-unused-{data['months']:g}mo-{stamp}.xlsx"
    return Response(body, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "X-Filename": name})


@app.post("/api/test-switch")
def test_switch():
    payload = request.json or {}
    rows, problems = clean_switch_rows([payload.get("switch", {})], load_settings()["default_protocol"])
    if problems or not rows:
        return jsonify({"ok": False, "message": (problems or ["Enter an address."])[0]}), 400
    settings = load_settings()
    snmp, problems = _snmp_for_run(payload)
    if problems:
        return jsonify({"ok": False, "message": " ".join(problems)}), 400
    if snmp is None:
        login = logins_from(payload)[rows[0]["protocol"]]
        if not login.password:
            return jsonify({"ok": False, "message": "Enter the password under Log in (CLI) first."}), 400
    started = datetime.now()
    if snmp:
        import snmpread
        info = snmpread.check_switch(rows[0], snmp["creds"], float(settings["months"]), snmp["settings"], DEBUG_DIR)
    else:
        info = analyzer.check_switch(rows[0], login, float(settings["months"]), settings["timeout"], DEBUG_DIR)
    seconds = round((datetime.now() - started).total_seconds(), 1)
    if info["problem"] and not info["ports"]:
        return jsonify({"ok": False, "message": info["problem"]})
    s = analyzer.summarize(info)
    return jsonify({"ok": True, "name": s["name"], "ports": s["ports"], "inactive": s["inactive"],
                    "unsure": s["unsure"], "uptime_days": s["uptime_days"], "problem": s["problem"],
                    "seconds": seconds, "hostname": info["hostname"], "snmp_location": info["snmp_location"]})


# ---------------------------------------------------------------------------
# Stack topology: one Cisco stack, every member's ports 1-48, VLANs and use
# ---------------------------------------------------------------------------
@app.get("/topology")
def topology_form():
    return render_template("topology_form.html")


@app.get("/api/topology/pages")
def topology_pages():
    return jsonify({"pages": topology.list_pages(TOPOLOGY_DIR), "total": len(saved_items("topology"))})


@app.post("/api/topology")
def topology_run():
    payload = request.json or {}
    address = str(payload.get("address", "")).strip()
    saved = next((s for s in load_switches() if s["address"] == address), None)
    settings = load_settings()
    protocol = sw.clean_protocol(payload.get("protocol") or (saved or {}).get("protocol")
                                 or settings["default_protocol"])
    vendor = (saved or {}).get("type") or sw.clean_type(payload.get("type") or "cisco_ios")
    problems = []
    if not address:
        problems.append("Pick a stack, or type its address.")
    elif vendor not in topology.VENDORS:
        problems.append(f"{address} is a {sw.TYPES.get(vendor, vendor)}. Only Cisco Catalyst and "
                        "Dell PowerConnect stacks can be drawn.")
    if not protocol:
        problems.append("Connection must be SSH or Telnet.")
    try:
        months = parse_months(payload.get("months", settings["months"]))
    except (TypeError, ValueError):
        months = None
        problems.append("Months must be a number from 0.5 to 120.")
    snmp, more = _snmp_for_run(payload)
    problems += more
    login = logins_from(payload)["telnet"]
    if snmp is None and not more and not login.password:
        problems.append("Enter the password.")
    if problems:
        return jsonify({"ok": False, "problems": problems}), 400
    remember_read("topology", read_choice(payload))
    where = ", ".join(x for x in ((saved or {}).get("building"), (saved or {}).get("location")) if x)
    try:
        if snmp:          # the switch list's protocol (or the default) is kept on the page for the cable test
            data, _, path = topology.run_topology_snmp(address, vendor, snmp["creds"], snmp["settings"], months,
                                                       TOPOLOGY_DIR, where=where, protocol=protocol)
        else:
            data, _, path = topology.run_topology(address, protocol, login, months, int(settings["timeout"]),
                                                  TOPOLOGY_DIR, where=where, progress=lambda msg: None,
                                                  vendor=vendor)
    except ValueError as exc:            # (run_topology_snmp: the switch didn't answer SNMP, and why)
        return jsonify({"ok": False, "problems": [f"Couldn't read {address}: {exc}"]}), 502
    except Exception as exc:
        return jsonify({"ok": False, "problems": [f"Couldn't read {address}: {sw.friendly_error(exc)}"]}), 502
    return jsonify({"ok": True, "url": f"/topology/page/{path.name}", "summary": data["summary"]})


@app.post("/api/topology/cable-test")
def topology_cable_test():
    """Run the cable test (TDR) on one port. The page asks the user to confirm first: the link drops.
    It always logs in (telnet/SSH), whatever the page was drawn with: a test is an action, not a read."""
    payload = request.json or {}
    address = str(payload.get("address", "")).strip()
    port = str(payload.get("port", "")).strip()
    saved = next((s for s in load_switches() if s["address"] == address), None)
    settings = load_settings()
    protocol = sw.clean_protocol(payload.get("protocol") or (saved or {}).get("protocol")
                                 or settings["default_protocol"])
    vendor = (saved or {}).get("type") or sw.clean_type(payload.get("vendor") or "cisco_ios")
    problems = []
    if not address or address.startswith("demo-"):
        problems.append("The cable test only works on a real switch, not the made-up sample.")
    elif vendor not in topology.VENDORS:
        problems.append("The cable test works on Cisco Catalyst and Dell PowerConnect switches only.")
    if not protocol:
        problems.append("Connection must be SSH or Telnet.")
    login = logins_from(payload)["telnet"]
    if not login.password:
        problems.append("Enter the password.")
    if problems:
        return jsonify({"ok": False, "problems": problems}), 400
    try:
        result = topology.run_cable_test(address, vendor, protocol, login, port, int(settings["timeout"]),
                                         slow=bool(payload.get("chassis")))
    except ValueError as exc:
        return jsonify({"ok": False, "problems": [str(exc)]}), 400
    except Exception as exc:
        return jsonify({"ok": False, "problems": [f"Couldn't test {port} on {address}: "
                                                  f"{sw.friendly_error(exc)}"]}), 502
    if not result["ok"]:
        return jsonify({"ok": False, "problems": [result["problem"]], "raw": result.get("raw", "")}), 409
    return jsonify(result)


@app.get("/topology/page/<name>")
def topology_page(name):
    pages = (TOPOLOGY_DIR / "pages").resolve()
    path = (pages / name).resolve()
    if path.parent != pages or path.suffix != ".html" or not path.is_file():
        abort(404)
    return Response(path.read_text(encoding="utf-8"), mimetype="text/html")


@app.get("/topology/demo")
def topology_demo():
    vendor = "dell_powerconnect" if request.args.get("type", "").lower().startswith("dell") else "cisco_ios"
    _, html, _ = topology.run_demo(save=False, vendor=vendor)
    return html


# ---------------------------------------------------------------------------
# All topologies: every switch's drawing in one PDF (topobook.py)
# ---------------------------------------------------------------------------
@app.get("/topology/all")
def topologies_page():
    return render_template("topologies.html")


@app.post("/api/topologies/run")
def topologies_run():
    global book_job
    payload = request.json or {}
    with book_lock:
        if book_job.state == "running":
            return jsonify({"ok": False, "problems": ["The switches are already being drawn."]}), 409
        listed = load_switches()
        chosen, label = pick_switches(str(payload.get("scope", "")), listed)
        problems = []
        if not chosen:
            problems.append("Add your switches on the Port Analyzer page first." if not listed
                            else "No switches match that choice.")
        try:
            months = parse_months(payload.get("months", load_settings()["months"]))
        except (TypeError, ValueError):
            months = None
            problems.append("Months must be a number from 0.5 to 120.")
        snmp, more = _snmp_for_run({"read": "snmp"})        # SNMP first, always
        logins = None
        if read_choice(payload) == "cli":                     # then log in, but only where SNMP couldn't read
            logins = logins_from(payload)
            more += _cli_problems(payload, [s for s in chosen if s["type"] in topology.VENDORS], logins)
        problems = list(dict.fromkeys(problems + more))
        if problems:
            return jsonify({"ok": False, "problems": problems}), 400
        settings = remember_read("topologies", read_choice(payload))
        book_job = analyzer.Job()
        threading.Thread(target=topobook.run_job,
                         args=(book_job, chosen, snmp, settings, months, TOPOLOGY_DIR, DEBUG_DIR, label),
                         kwargs={"learn": learn_from_switches, "logins": logins}, daemon=True).start()
    return jsonify({"ok": True})


@app.post("/api/topologies/stop")
def topologies_stop():
    book_job.stop_requested.set()
    book_job.log("Stopping after the switches already in progress finish...", "warn")
    return jsonify({"ok": True})


@app.get("/api/topologies/job")
def topologies_job_status():
    return jsonify(book_job.snapshot(int(request.args.get("since", 0))))


@app.get("/api/topologies/runs")
def topologies_runs():
    return jsonify({"runs": topobook.list_runs(TOPOLOGY_DIR / "all"), "total": len(saved_items("topologies"))})


def _book_file(run, style, ext):
    """One saved file of a run, or 404. `run` and `style` come from the browser, so both are checked."""
    folder = topobook.run_folder(TOPOLOGY_DIR / "all", run)
    if not folder or style not in topobook.STYLES or not (folder / f"{style}.{ext}").is_file():
        abort(404)
    return (folder / f"{style}.{ext}").read_bytes()


@app.get("/topology/all/view/<run>/<style>")
def topologies_view(run, style):
    return Response(_book_file(run, style, "html"), mimetype="text/html")


@app.get("/topology/all/download/<run>/<style>")
def topologies_download(run, style):
    name = f"switch-topologies-{run}{'-color' if style == 'color' else ''}.pdf"
    return Response(_book_file(run, style, "pdf"), mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/topology/all/demo")
def topologies_demo():
    return topobook.run_demo("color" if request.args.get("style") == "color" else "bw")


# ---------------------------------------------------------------------------
# Port documentation: CSVs of every port on every switch, with MAC addresses
# ---------------------------------------------------------------------------
@app.get("/port-docs")
def docs_page():
    return render_template("docs.html")


@app.post("/api/docs/run")
def docs_run():
    global docs_job
    payload = request.json or {}
    with docs_lock:
        if docs_job.state == "running":
            return jsonify({"ok": False, "problems": ["CSVs are already being made."]}), 409
        problems = []
        try:
            months = parse_months(payload.get("months", 6))
        except (TypeError, ValueError):
            months = None
            problems.append("Months must be a number from 0.5 to 120.")
        chosen, label = pick_switches(str(payload.get("scope", "")), load_switches())
        if not chosen:
            problems.append("Add your switches on the Port Analyzer page first." if not load_switches()
                            else "No switches match that choice.")
        snmp, logins, more = _read_setup(payload, chosen)
        problems = list(dict.fromkeys(problems + more))
        if problems:
            return jsonify({"ok": False, "problems": problems}), 400
        settings = remember_read("docs", read_choice(payload))
        docs_job = analyzer.Job()
        threading.Thread(target=portdocs.run_job,
                         args=(docs_job, chosen, logins, months, settings, DOCS_DIR, TOPOLOGY_DIR,
                               DEBUG_DIR, label),
                         kwargs={"learn": learn_from_switches, "snmp": snmp}, daemon=True).start()
    return jsonify({"ok": True})


@app.post("/api/docs/stop")
def docs_stop():
    docs_job.stop_requested.set()
    docs_job.log("Stopping after the switches already in progress finish...", "warn")
    return jsonify({"ok": True})


@app.get("/api/docs/job")
def docs_status():
    return jsonify(docs_job.snapshot(int(request.args.get("since", 0))))


@app.get("/api/docs/runs")
def docs_runs():
    return jsonify({"runs": portdocs.list_runs(DOCS_DIR), "total": len(saved_items("docs"))})


@app.get("/port-docs/download/<run>/<kind>")
def docs_download(run, kind):
    """kind: 'all' (one CSV, every switch) or 'zip' (one CSV per switch)."""
    folder = portdocs.run_folder(DOCS_DIR, run)
    if not folder or kind not in ("all", "zip"):
        abort(404)
    if kind == "all":
        body, mimetype, name = (folder / "all-switches.csv").read_bytes(), "text/csv", f"port-docs-{run}.csv"
    else:
        body, mimetype, name = portdocs.zip_bytes(folder), "application/zip", f"port-docs-{run}-per-switch.zip"
    return Response(body, mimetype=mimetype, headers={"Content-Disposition": f'attachment; filename="{name}"'})


# ---------------------------------------------------------------------------
# LLDP neighbors: what's plugged into each port (phones, access points, switches...), as a page and CSVs
# ---------------------------------------------------------------------------
@app.get("/lldp")
def lldp_page():
    return render_template("lldp.html")


@app.post("/api/lldp/run")
def lldp_run():
    global lldp_job
    payload = request.json or {}
    with lldp_lock:
        if lldp_job.state == "running":
            return jsonify({"ok": False, "problems": ["Neighbors are already being read."]}), 409
        problems = []
        chosen, label = pick_switches(str(payload.get("scope", "")), load_switches())
        if not chosen:
            problems.append("Add your switches on the Port Analyzer page first." if not load_switches()
                            else "No switches match that choice.")
        snmp, logins, more = _read_setup(payload, chosen)
        problems = list(dict.fromkeys(problems + more))
        if problems:
            return jsonify({"ok": False, "problems": problems}), 400
        settings = remember_read("lldp", read_choice(payload))
        lldp_job = analyzer.Job()
        threading.Thread(target=lldp.run_job,
                         args=(lldp_job, chosen, logins, settings, LLDP_DIR, DEBUG_DIR, label),
                         kwargs={"learn": learn_from_switches, "snmp": snmp}, daemon=True).start()
    return jsonify({"ok": True})


@app.post("/api/lldp/stop")
def lldp_stop():
    lldp_job.stop_requested.set()
    lldp_job.log("Stopping after the switches already in progress finish...", "warn")
    return jsonify({"ok": True})


@app.get("/api/lldp/job")
def lldp_job_status():
    return jsonify(lldp_job.snapshot(int(request.args.get("since", 0))))


@app.get("/api/lldp/runs")
def lldp_runs():
    return jsonify({"runs": lldp.list_runs(LLDP_DIR), "total": len(saved_items("lldp"))})


@app.get("/lldp/view/<run>")
def lldp_view(run):
    folder = lldp.run_folder(LLDP_DIR, run)
    if not folder:
        abort(404)
    return render_template("lldp_view.html", data=lldp.load_data(folder), run=run)


@app.get("/lldp/demo")
def lldp_demo():
    return render_template("lldp_view.html", data=lldp.run_demo(), run="")


@app.get("/lldp/download/<run>/<kind>")
def lldp_download(run, kind):
    """kind: 'devices' (a row per device), 'ports' (a row per port) or 'zip' (one CSV per switch)."""
    folder = lldp.run_folder(LLDP_DIR, run)
    if not folder or kind not in ("devices", "ports", "zip"):
        abort(404)
    if kind == "devices":
        body, mimetype, name = (folder / "devices.csv").read_bytes(), "text/csv", f"lldp-devices-{run}.csv"
    elif kind == "ports":
        body, mimetype, name = (folder / "every-port.csv").read_bytes(), "text/csv", f"lldp-every-port-{run}.csv"
    else:
        body, mimetype, name = lldp.zip_bytes(folder), "application/zip", f"lldp-{run}-per-switch.zip"
    return Response(body, mimetype=mimetype, headers={"Content-Disposition": f'attachment; filename="{name}"'})


# ---------------------------------------------------------------------------
# Access points: which switch and port each one is on (over SNMP only), to plan replacing them
# ---------------------------------------------------------------------------
@app.get("/aps")
def aps_page():
    return render_template("aps.html")


def _ap_prefix_state(settings=None):
    settings = settings or load_settings()
    return {"prefixes": [aps.shown_prefix(p) for p in aps.prefixes_from(settings)],
            "custom": isinstance(settings.get("ap_prefixes"), list),
            "default": [aps.shown_prefix(p) for p in aps.DEFAULT_PREFIXES]}


@app.get("/api/aps/prefixes")
def aps_prefixes():
    return jsonify({"ok": True, **_ap_prefix_state()})


@app.post("/api/aps/prefixes")
def aps_prefixes_save():
    """{"text": the prefixes, one per line} saves them; {"reset": true} goes back to the default list."""
    payload = request.json or {}
    settings = load_settings()
    if payload.get("reset") is True:
        settings["ap_prefixes"] = None
    else:
        good, bad = aps.parse_prefixes(payload.get("text", ""))
        if bad:
            return jsonify({"ok": False, "problems": ["Not a MAC prefix (6 hex digits, like 00:0B:86): "
                                                      + ", ".join(bad[:10])]}), 400
        if not good:
            return jsonify({"ok": False, "problems": ["Enter at least one prefix, or go back to the default list."]}), 400
        settings["ap_prefixes"] = good
    save_settings(settings)
    return jsonify({"ok": True, **_ap_prefix_state(settings)})


@app.post("/api/aps/run")
def aps_run():
    global aps_job
    payload = request.json or {}
    with aps_lock:
        if aps_job.state == "running":
            return jsonify({"ok": False, "problems": ["Access points are already being looked for."]}), 409
        listed = load_switches()
        chosen, label = pick_switches(str(payload.get("scope", "")), listed)
        problems = []
        if not chosen:
            problems.append("Add your switches on the Port Analyzer page first." if not listed
                            else "No switches match that choice.")
        snmp, more = _snmp_for_run({"read": "snmp"})        # SNMP first, always
        logins = None
        if read_choice(payload) == "cli":                     # then log in, but only where SNMP couldn't read
            logins = logins_from(payload)
            more += _cli_problems(payload, chosen, logins)
        problems = list(dict.fromkeys(problems + more))
        if problems:
            return jsonify({"ok": False, "problems": problems}), 400
        settings = remember_read("aps", read_choice(payload))
        busy = int(TRACKER.settings().get("busy_limit", tracker.DEFAULT_SETTINGS["busy_limit"]))
        aps_job = analyzer.Job()
        threading.Thread(target=aps.run_job,
                         args=(aps_job, chosen, listed, snmp, settings, APS_DIR, DEBUG_DIR, label,
                               aps.prefixes_from(settings), busy),
                         kwargs={"learn": learn_from_switches, "logins": logins}, daemon=True).start()
    return jsonify({"ok": True})


@app.post("/api/aps/stop")
def aps_stop():
    aps_job.stop_requested.set()
    aps_job.log("Stopping after the switches already in progress finish...", "warn")
    return jsonify({"ok": True})


@app.get("/api/aps/job")
def aps_job_status():
    return jsonify(aps_job.snapshot(int(request.args.get("since", 0))))


@app.get("/api/aps/runs")
def aps_runs():
    return jsonify({"runs": aps.list_runs(APS_DIR), "total": len(saved_items("aps"))})


@app.get("/aps/view/<run>")
def aps_view(run):
    folder = aps.run_folder(APS_DIR, run)
    if not folder:
        abort(404)
    return render_template("aps_view.html", data=aps.load_data(folder), run=run, columns=aps.COLUMNS)


@app.get("/aps/demo")
def aps_demo():
    return render_template("aps_view.html", data=aps.run_demo(), run="", columns=aps.COLUMNS)


@app.get("/aps/download/<run>")
def aps_download(run):
    folder = aps.run_folder(APS_DIR, run)
    if not folder:
        abort(404)
    return Response((folder / "access-points.csv").read_bytes(), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="access-points-{run}.csv"'})


# ---------------------------------------------------------------------------
# Config change: run commands, and find a config line and remove it (configchange.py). The only part that changes
# switches. It always logs in, with the login typed for the run.
# ---------------------------------------------------------------------------
@app.get("/config")
def config_page():
    return render_template("config.html")


def _ticked(payload):
    """(the ticked switches in the list's order, problems). Only switches on the switch list."""
    asked = payload.get("addresses")
    asked = {str(a) for a in asked} if isinstance(asked, list) else set()
    chosen = [s for s in load_switches() if s["address"] in asked]
    problems = [] if asked else ["Tick at least one switch."]
    unknown = sorted(asked - {s["address"] for s in chosen})
    if unknown:
        problems.append(f"Not on your switch list: {', '.join(unknown[:5])}. Reload the page.")
    return chosen, problems


def _one_line(value):
    text = str(value or "").strip()
    return text if text.isprintable() and len(text) <= 300 else None


@app.post("/api/config/preview")
def config_preview():
    """What would be sent, and what to be careful about. Contacts no switch."""
    payload = request.json or {}
    mode = "config" if payload.get("mode") == "config" else "show"
    lines, problems = configchange.clean_lines(payload.get("commands"), mode)
    chosen, more = _ticked(payload)
    logins = logins_from(payload)
    problems += more + _cli_problems(payload, chosen, logins)
    if problems:
        return jsonify({"ok": False, "problems": list(dict.fromkeys(problems))}), 400
    notes = configchange.careful(lines) if mode == "config" else []
    kinds = sorted({sw.TYPES[s["type"]] for s in chosen})
    if mode == "config" and len(kinds) > 1:
        notes.append(f"You ticked {len(kinds)} kinds of switch ({'; '.join(kinds)}). They all get the same lines, and "
                     "each kind has its own way of typing them.")
    return jsonify({"ok": True, "lines": [configchange.mask_secrets(ln) for ln in lines], "notes": notes})


def _start_config(job, chosen, logins, payload, work, changes, info=None, first=None, keep=True):
    """Start the run in the background. Call it with config_lock held. keep: save a record of it in data/config."""
    global config_job
    job.state = "running"                      # now, not when the thread gets going: a second click finds it busy
    config_job = job
    threading.Thread(target=configchange.run_job,
                     args=(job, chosen, logins, load_settings(), work, changes,
                           payload.get("stop_on_problem", True) is not False, CONFIG_DIR if keep else None),
                     kwargs={"who": logins["telnet"].username or logins["ssh"].username, "info": info, "first": first},
                     daemon=True).start()
    return jsonify({"ok": True})


CONFIG_BUSY = "A config run is already going. Wait for it, or stop it."
CONFIG_CONFIRM = "Look over what will be sent first, then confirm it."


@app.post("/api/config/run")
def config_run():
    """{"mode": "show"|"config", "commands", "addresses", login..., "save", "stop_on_problem", "confirm": true}"""
    payload = request.json or {}
    changes = payload.get("mode") == "config"
    with config_lock:
        if config_job.state == "running":
            return jsonify({"ok": False, "problems": [CONFIG_BUSY]}), 409
        lines, problems = configchange.clean_lines(payload.get("commands"), "config" if changes else "show")
        chosen, more = _ticked(payload)
        logins = logins_from(payload)
        problems += more + _cli_problems(payload, chosen, logins)
        if changes and payload.get("confirm") is not True:
            problems.append(CONFIG_CONFIRM)
        if problems:
            return jsonify({"ok": False, "problems": list(dict.fromkeys(problems))}), 400
        save = payload.get("save", True) is not False
        n = f"{len(chosen)} switch{'' if len(chosen) == 1 else 'es'}"
        shown = [configchange.mask_secrets(ln) for ln in lines]
        if changes:
            plan = configchange.plan_send(lines)
            job = configchange.Job("change", f"Changing the config on {n}: {'; '.join(shown)}")

            def work(switch, login, timeout):
                return configchange.change_one(switch, login, timeout, save, plan)
        else:
            job = configchange.Job("show", f"Running on {n}: {'; '.join(shown)}")

            def work(switch, login, timeout):
                return configchange.show_one(switch, login, timeout, lines)
        return _start_config(job, chosen, logins, payload, work, changes, {"lines": shown})


@app.post("/api/config/find")
def config_find():
    """{"line", "section" (optional), "addresses", login...}: look only."""
    payload = request.json or {}
    with config_lock:
        if config_job.state == "running":
            return jsonify({"ok": False, "problems": [CONFIG_BUSY]}), 409
        line, section = _one_line(payload.get("line")), _one_line(payload.get("section"))
        problems = []
        if not line:
            problems.append("Type the config line to look for, on one line." if line == "" else "That line can't be used.")
        if section is None:
            problems.append("That section can't be used.")
        chosen, more = _ticked(payload)
        logins = logins_from(payload)
        problems += more + _cli_problems(payload, chosen, logins)
        if problems:
            return jsonify({"ok": False, "problems": list(dict.fromkeys(problems))}), 400
        shown = configchange.mask_secrets(line) + (f" (inside {configchange.mask_secrets(section)})" if section else "")
        job = configchange.Job("find", f"Looking for: {shown}")
        job.search = {"line": line, "section": section}

        def work(switch, login, timeout):
            return configchange.find_one(switch, login, timeout, line, section)
        return _start_config(job, chosen, logins, payload, work, False, {"lines": [shown]})


@app.post("/api/config/remove")
def config_remove():
    """Remove what the last find showed, from the ticked switches: {"addresses", login..., "save", "confirm": true}."""
    payload = request.json or {}
    with config_lock:
        if config_job.state == "running":
            return jsonify({"ok": False, "problems": [CONFIG_BUSY]}), 409
        search = config_job.search if config_job.kind == "find" and config_job.state in ("done", "stopped") else None
        if not search:
            return jsonify({"ok": False, "problems": ["Find the line first."]}), 409
        seen = {r["address"]: r["_hits"] for r in config_job.results if r["state"] == "found"}
        chosen, problems = _ticked(payload)
        if any(s["address"] not in seen for s in chosen):
            problems.append("Only switches where the line was found can be ticked.")
        logins = logins_from(payload)
        problems += _cli_problems(payload, chosen, logins)
        if payload.get("confirm") is not True:
            problems.append(CONFIG_CONFIRM)
        if problems:
            return jsonify({"ok": False, "problems": list(dict.fromkeys(problems))}), 400
        save = payload.get("save", True) is not False
        line, section = search["line"], search["section"]
        shown = configchange.mask_secrets(line) + (f" (inside {configchange.mask_secrets(section)})" if section else "")
        job = configchange.Job("remove", f"Removing from {len(chosen)} switch{'' if len(chosen) == 1 else 'es'}: {shown}")

        def work(switch, login, timeout):
            plan = configchange.plan_remove(line, section, seen[switch["address"]], switch["type"])
            return configchange.change_one(switch, login, timeout, save, plan)
        return _start_config(job, chosen, logins, payload, work, True, {"lines": [shown]})


@app.post("/api/config/compare")
def config_compare():
    """{"reference", "addresses", "section" (optional), login...}: is each switch the same as the reference? Looks only."""
    payload = request.json or {}
    with config_lock:
        if config_job.state == "running":
            return jsonify({"ok": False, "problems": [CONFIG_BUSY]}), 409
        problems = []
        section = _one_line(payload.get("section"))
        if section is None:
            problems.append("That section can't be used.")
        reference = next((s for s in load_switches() if s["address"] == payload.get("reference")), None)
        if not reference:
            problems.append("Pick the reference switch.")
        ticked, more = _ticked(payload)
        chosen = [s for s in ticked if s != reference]
        if ticked and not chosen:
            more.append("Tick at least one switch besides the reference.")
        logins = logins_from(payload)
        problems += more + _cli_problems(payload, chosen + ([reference] if reference else []), logins)
        if problems:
            return jsonify({"ok": False, "problems": list(dict.fromkeys(problems))}), 400
        name = reference["name"] or reference["address"]
        shown = f"Comparing {len(chosen)} switch{'' if len(chosen) == 1 else 'es'} with {name}" + (
            f", only {configchange.mask_secrets(section)}" if section else "")
        job = configchange.Job("compare", shown)
        ref = {}

        def first(timeout):
            return configcompare.read_reference(reference, logins[reference["protocol"]], timeout, section, ref)

        def work(switch, login, timeout):
            return configcompare.compare_one(switch, login, timeout, section, reference, ref)
        return _start_config(job, chosen, logins, payload, work, False, {"reference": name}, first)


@app.post("/api/config/ports-look")
def config_ports_look():
    """{"source", "port", "ports", "description", "addresses", login...}: what copying a port would send. Looks only."""
    payload = request.json or {}
    with config_lock:
        if config_job.state == "running":
            return jsonify({"ok": False, "problems": [CONFIG_BUSY]}), 409
        problems = []
        src = next((s for s in load_switches() if s["address"] == payload.get("source")), None)
        if not src:
            problems.append("Pick the switch to copy from.")
        one, problem = portcopy.parse_ports(payload.get("port"))
        if len(one) != 1:
            problems.append("Type the one port to copy from, like Gi1/0/5.")
        typed, problem = portcopy.parse_ports(payload.get("ports"))
        if problem:
            problems.append(problem)
        chosen, more = _ticked(payload)
        logins = logins_from(payload)
        problems += more + _cli_problems(payload, chosen + ([src] if src else []), logins)
        if problems:
            return jsonify({"ok": False, "problems": list(dict.fromkeys(problems))}), 400
        described = payload.get("description") is True
        what = f"{one[0]} on {src['name'] or src['address']}"
        job = configchange.Job("portlook", f"Looking at copying {what} to {', '.join(str(payload['ports']).split())} on "
                                           f"{len(chosen)} switch{'' if len(chosen) == 1 else 'es'}")
        source = {}
        job.search = {"source": source, "typed": typed, "description": described, "what": what}

        def first(timeout):
            return portcopy.read_source(src, logins[src["protocol"]], timeout, one[0], source)

        def work(switch, login, timeout):
            return portcopy.look_one(switch, login, timeout, source, src["type"], typed, described)
        return _start_config(job, chosen, logins, payload, work, False, None, first)


@app.post("/api/config/ports-copy")
def config_ports_copy():
    """Send what the last look showed, to the ticked switches: {"addresses", login..., "save", "confirm": true}."""
    payload = request.json or {}
    with config_lock:
        if config_job.state == "running":
            return jsonify({"ok": False, "problems": [CONFIG_BUSY]}), 409
        look = config_job.search if config_job.kind == "portlook" and config_job.state in ("done", "stopped") else None
        if not look:
            return jsonify({"ok": False, "problems": ["Look at the ports first."]}), 409
        ready = {r["address"]: r for r in config_job.results if r["state"] == "ready"}
        chosen, problems = _ticked(payload)
        if any(s["address"] not in ready for s in chosen):
            problems.append("Only switches with ports to change can be ticked.")
        logins = logins_from(payload)
        problems += _cli_problems(payload, chosen, logins)
        if payload.get("confirm") is not True:
            problems.append(CONFIG_CONFIRM)
        if problems:
            return jsonify({"ok": False, "problems": list(dict.fromkeys(problems))}), 400
        save = payload.get("save", True) is not False
        n = sum(len(ready[s["address"]]["ports"]) for s in chosen)
        job = configchange.Job("portcopy", f"Copying {look['what']} to {n} port{'' if n == 1 else 's'} on "
                                           f"{len(chosen)} switch{'' if len(chosen) == 1 else 'es'}")

        def work(switch, login, timeout):
            seen = ready[switch["address"]]
            plan = portcopy.plan_copy(switch["address"], look["source"], look["typed"], seen["_info"], look["description"],
                                      seen["_seen"])
            return configchange.change_one(switch, login, timeout, save, plan)
        return _start_config(job, chosen, logins, payload, work, True)


@app.post("/api/config/stop")
def config_stop():
    config_job.stop_requested.set()
    config_job.log("Stopping. Switches already in progress finish first, so none is left half done...", "warn")
    return jsonify({"ok": True})


@app.get("/api/config/job")
def config_job_status():
    job = config_job
    snap = job.snapshot(int(request.args.get("since", 0)))
    snap["kind"] = job.kind
    if job.state != "running":
        snap["results"] = job.public_results()
    return jsonify(snap)


@app.get("/api/config/runs")
def config_runs():
    return jsonify({"runs": configchange.list_runs(CONFIG_DIR), "total": len(saved_items("config"))})


@app.get("/api/config/runs/<run>")
def config_run_details(run):
    folder = configchange.run_folder(CONFIG_DIR, run)
    if not folder:
        abort(404)
    return jsonify(configchange.load_run(folder))


# ---------------------------------------------------------------------------
# Port descriptions: what each says, what's really on the port, and updating the ticked ones (portdesc.py). Checking
# reads like Access points does; updating is a config job, so it can't run at the same time as another change.
# ---------------------------------------------------------------------------
@app.get("/descriptions")
def descriptions_page():
    return render_template("descriptions.html")


@app.post("/api/descriptions/run")
def descriptions_run():
    """{"kind": "trunks"|"ports", "scope", "read", login (only for "cli")}: look only."""
    global desc_job
    payload = request.json or {}
    with desc_lock:
        if desc_job.state == "running":
            return jsonify({"ok": False, "problems": ["Descriptions are already being checked."]}), 409
        listed = load_switches()
        kind = "ports" if payload.get("kind") == "ports" else "trunks"
        scope = str(payload.get("scope", ""))
        chosen, label = pick_switches(scope, listed)
        problems = []
        if not listed:
            problems.append("Add your switches on the Port Analyzer page first.")
        elif kind == "ports" and (not scope.startswith("s:") or len(chosen) != 1):
            problems.append("Pick one switch.")
        elif not chosen:
            problems.append("No switches match that choice.")
        snmp, more = _snmp_for_run({"read": "snmp"})        # SNMP first, always
        logins = None
        if read_choice(payload) == "cli":                     # then log in, but only where SNMP couldn't read
            logins = logins_from(payload)
            more += _cli_problems(payload, chosen, logins)
        problems = list(dict.fromkeys(problems + more))
        if problems:
            return jsonify({"ok": False, "problems": problems}), 400
        settings = remember_read("descriptions", read_choice(payload))
        tracked = TRACKER.settings()
        servers, _bad = tracker.parse_servers(tracked.get("dhcp_servers", ""))
        known = {d["mac"]: d for d in TRACKER.history().get("devices", {}).values() if d.get("mac")}
        desc_job = analyzer.Job()
        desc_job.state = "running"
        threading.Thread(target=portdesc.run_job,
                         args=(desc_job, kind, chosen, listed, snmp, settings, DESC_DIR, DEBUG_DIR, label),
                         kwargs={"busy": int(tracked.get("busy_limit", tracker.DEFAULT_SETTINGS["busy_limit"])),
                                 "learn": learn_from_switches, "logins": logins, "known": known,
                                 "dhcp": (lambda: tracker.read_dhcp(servers)) if servers else None}, daemon=True).start()
    return jsonify({"ok": True})


@app.post("/api/descriptions/stop")
def descriptions_stop():
    desc_job.stop_requested.set()
    desc_job.log("Stopping after the switches already in progress finish...", "warn")
    return jsonify({"ok": True})


@app.get("/api/descriptions/job")
def descriptions_job_status():
    return jsonify(desc_job.snapshot(int(request.args.get("since", 0))))


@app.get("/api/descriptions/runs")
def descriptions_runs():
    return jsonify({"runs": portdesc.list_runs(DESC_DIR), "total": len(saved_items("descriptions"))})


@app.get("/descriptions/view/<run>")
def descriptions_view(run):
    folder = portdesc.run_folder(DESC_DIR, run)
    if not folder:
        abort(404)
    return render_template("descriptions_view.html", data=portdesc.load_data(folder), run=run, limits=portdesc.LIMITS,
                           limit=portdesc.LIMIT)


@app.get("/descriptions/demo")
def descriptions_demo():
    kind = "ports" if request.args.get("kind") == "ports" else "trunks"
    return render_template("descriptions_view.html", data=portdesc.run_demo(kind), run="", limits=portdesc.LIMITS,
                           limit=portdesc.LIMIT)


@app.get("/descriptions/download/<run>")
def descriptions_download(run):
    folder = portdesc.run_folder(DESC_DIR, run)
    if not folder:
        abort(404)
    return Response((folder / "port-descriptions.csv").read_bytes(), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="port-descriptions-{run}.csv"'})


def _picked_descriptions(payload):
    """({address: [{"port", "old", "new"}]}, chosen switches, problems) from {"run", "picks": [{"address", "port",
    "description"}]}. Only ports in that saved check, on switches still on the list."""
    run = payload.get("run")
    folder = portdesc.run_folder(DESC_DIR, run) if isinstance(run, str) else None
    if not folder:
        return {}, [], ["That check isn't saved any more. Check again."]
    rows = {(r["address"], r["port"]): r for r in portdesc.load_data(folder)["rows"]}
    listed = {s["address"]: s for s in load_switches()}
    asked = payload.get("picks")
    picks, problems = {}, []
    for p in asked if isinstance(asked, list) else []:
        row = rows.get((str(p.get("address")), str(p.get("port")))) if isinstance(p, dict) else None
        if not row:
            problems.append("A ticked port isn't in this check. Reload the page.")
            continue
        switch = listed.get(row["address"])
        if not switch:
            problems.append(f"{row['switch']} ({row['address']}) isn't on your switch list any more.")
            continue
        text, problem = portdesc.clean(p.get("description"), switch["type"])
        if problem:
            problems.append(f"{row['switch']} {row['port']}: the description {problem}.")
        elif not any(x["port"] == row["port"] for x in picks.setdefault(row["address"], [])):
            picks[row["address"]].append({"port": row["port"], "old": row["current"], "new": text})
    if not picks and not problems:
        problems.append("Tick at least one port.")
    return picks, [s for a, s in listed.items() if a in picks], list(dict.fromkeys(problems))


@app.post("/api/descriptions/preview")
def descriptions_preview():
    """What would be sent to each switch. Contacts no switch."""
    payload = request.json or {}
    picks, chosen, problems = _picked_descriptions(payload)
    problems += _cli_problems(payload, chosen, logins_from(payload))
    if problems:
        return jsonify({"ok": False, "problems": problems[:12]}), 400
    return jsonify({"ok": True, "switches": [
        {"name": s["name"] or s["address"], "address": s["address"], "ports": [
            {"port": p["port"], "old": p["old"], "line": configchange.mask_secrets(portdesc.line_for(p["new"], s["type"]))}
            for p in picks[s["address"]]]} for s in chosen]})


@app.post("/api/descriptions/send")
def descriptions_send():
    """{"run", "picks", login..., "save", "stop_on_problem", "confirm": true}. Followed at /api/config/job."""
    payload = request.json or {}
    with config_lock:
        if config_job.state == "running":
            return jsonify({"ok": False, "problems": [CONFIG_BUSY]}), 409
        picks, chosen, problems = _picked_descriptions(payload)
        logins = logins_from(payload)
        problems += _cli_problems(payload, chosen, logins)
        if payload.get("confirm") is not True:
            problems.append(CONFIG_CONFIRM)
        if problems:
            return jsonify({"ok": False, "problems": problems[:12]}), 400
        save = payload.get("save", True) is not False
        n = sum(len(p) for p in picks.values())
        job = configchange.Job("describe", f"Updating the description of {n} port{'' if n == 1 else 's'} on "
                                           f"{len(chosen)} switch{'' if len(chosen) == 1 else 'es'}")

        def work(switch, login, timeout):
            return configchange.change_one(switch, login, timeout, save,
                                           portdesc.plan_update(picks[switch["address"]], switch["type"]))
        return _start_config(job, chosen, logins, payload, work, True)


# ---------------------------------------------------------------------------
# Voice VLAN check: the ports with an Avaya phone, and whether they have a voice VLAN (voicevlan.py). Checking reads like
# Access points does; adding the voice VLAN is a config job, so it can't run at the same time as another change.
# ---------------------------------------------------------------------------
@app.get("/voice")
def voice_page():
    return render_template("voice.html")


def _phone_prefix_state(settings=None):
    settings = settings or load_settings()
    return {"prefixes": [aps.shown_prefix(p) for p in voicevlan.prefixes_from(settings)],
            "custom": isinstance(settings.get("phone_prefixes"), list)}


@app.get("/api/voice/prefixes")
def voice_prefixes():
    return jsonify({"ok": True, **_phone_prefix_state()})


@app.post("/api/voice/prefixes")
def voice_prefixes_save():
    """{"text": the prefixes, one per line} saves them; {"reset": true} goes back to Avaya's."""
    payload = request.json or {}
    settings = load_settings()
    if payload.get("reset") is True:
        settings["phone_prefixes"] = None
    else:
        good, bad = aps.parse_prefixes(payload.get("text", ""))
        if bad:
            return jsonify({"ok": False, "problems": ["Not a MAC prefix (6 hex digits, like 00:1B:4F): " + ", ".join(bad[:10])]}), 400
        if not good:
            return jsonify({"ok": False, "problems": ["Enter at least one prefix, or go back to the default list."]}), 400
        settings["phone_prefixes"] = good
    save_settings(settings)
    return jsonify({"ok": True, **_phone_prefix_state(settings)})


@app.post("/api/voice/run")
def voice_run():
    """{"scope", "read", login (only for "cli")}: look only."""
    global voice_job
    payload = request.json or {}
    with voice_lock:
        if voice_job.state == "running":
            return jsonify({"ok": False, "problems": ["The phones are already being checked."]}), 409
        listed = load_switches()
        chosen, label = pick_switches(str(payload.get("scope", "")), listed)
        problems = []
        if not chosen:
            problems.append("No switches match that choice." if listed else "Add your switches on the Port Analyzer page first.")
        snmp, more = _snmp_for_run({"read": "snmp"})        # SNMP first, always
        logins = None
        if read_choice(payload) == "cli":                     # then log in, but only where SNMP couldn't read
            logins = logins_from(payload)
            more += _cli_problems(payload, chosen, logins)
        problems = list(dict.fromkeys(problems + more))
        if problems:
            return jsonify({"ok": False, "problems": problems}), 400
        settings = remember_read("voice", read_choice(payload))
        busy = int(TRACKER.settings().get("busy_limit", tracker.DEFAULT_SETTINGS["busy_limit"]))
        voice_job = analyzer.Job()
        voice_job.state = "running"
        threading.Thread(target=voicevlan.run_job, args=(voice_job, chosen, listed, snmp, settings, VOICE_DIR, DEBUG_DIR, label),
                         kwargs={"busy": busy, "learn": learn_from_switches, "logins": logins}, daemon=True).start()
    return jsonify({"ok": True})


@app.post("/api/voice/stop")
def voice_stop():
    voice_job.stop_requested.set()
    voice_job.log("Stopping after the switches already in progress finish...", "warn")
    return jsonify({"ok": True})


@app.get("/api/voice/job")
def voice_job_status():
    return jsonify(voice_job.snapshot(int(request.args.get("since", 0))))


@app.get("/api/voice/runs")
def voice_runs():
    return jsonify({"runs": portdocs.list_runs(VOICE_DIR), "total": len(saved_items("voice"))})


def _voice_data(run):
    folder = portdocs.run_folder(VOICE_DIR, run) if isinstance(run, str) else None
    return json.loads((folder / "data.json").read_text(encoding="utf-8")) if folder else None


@app.get("/voice/view/<run>")
def voice_view(run):
    data = _voice_data(run)
    if not data:
        abort(404)
    return render_template("voice_view.html", data=data, run=run)


@app.get("/voice/demo")
def voice_demo():
    return render_template("voice_view.html", data=voicevlan.run_demo(), run="")


@app.get("/voice/download/<run>")
def voice_download(run):
    folder = portdocs.run_folder(VOICE_DIR, run)
    if not folder:
        abort(404)
    return Response((folder / "phones.csv").read_bytes(), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="phones-{run}.csv"'})


def _picked_phones(payload):
    """({address: [{"port", "vlan"}]}, chosen switches, problems, notes) from {"run", "picks": [{"address", "port", "vlan"}]}.
    Only ports that check said have no voice VLAN, or whose phone isn't using it (vlan "": only a restart), on Catalysts
    still on the list."""
    data = _voice_data(payload.get("run"))
    if not data:
        return {}, [], ["That check isn't saved any more. Check again."], []
    rows = {(r["address"], r["port"]): r for r in data["rows"]}
    listed = {s["address"]: s for s in load_switches()}
    asked = payload.get("picks")
    picks, problems, notes = {}, [], []
    for p in asked if isinstance(asked, list) else []:
        row = rows.get((str(p.get("address")), str(p.get("port")))) if isinstance(p, dict) else None
        if not row or not (row["fix"] or row["state"] == voicevlan.UNUSED):
            problems.append("A ticked port can't be changed from this check. Reload the page.")
            continue
        switch, where = listed.get(row["address"]), f"{row['switch']} {row['port']}"
        if not switch or switch["type"] not in voicevlan.FIXABLE:
            problems.append(f"{row['switch']} ({row['address']}) isn't on your switch list any more, or its type changed.")
            continue
        if not row["fix"]:                                     # it has a voice VLAN: only the phone needs a restart
            if not any(x["port"] == row["port"] for x in picks.setdefault(row["address"], [])):
                picks[row["address"]].append({"port": row["port"], "vlan": ""})
            continue
        typed, known = str(p.get("vlan", "")).strip(), data["vlans"].get(row["address"]) or []
        vlan = str(int(typed)) if re.fullmatch(r"[0-9]{1,4}", typed) else ""
        if not voicevlan._number(vlan):
            problems.append(f"{where}: type the voice VLAN, a number from 1 to 4094.")
        elif vlan == row["vlan"]:
            problems.append(f"{where}: VLAN {vlan} is the port's own VLAN, so it can't be its voice VLAN too.")
        elif known and vlan not in known:
            problems.append(f"{where}: VLAN {vlan} isn't on this switch. Create it first, and let it through the uplink, then check again.")
        elif not any(x["port"] == row["port"] for x in picks.setdefault(row["address"], [])):
            picks[row["address"]].append({"port": row["port"], "vlan": vlan})
            if not known:
                notes.append(f"The app couldn't read the VLAN list of {row['switch']}. Check that it has VLAN {vlan}.")
    if not picks and not problems:
        problems.append("Tick at least one port.")
    return picks, [s for a, s in listed.items() if a in picks], list(dict.fromkeys(problems)), list(dict.fromkeys(notes))


@app.post("/api/voice/preview")
def voice_preview():
    """What would be sent to each switch. Contacts no switch."""
    payload = request.json or {}
    picks, chosen, problems, notes = _picked_phones(payload)
    problems += _cli_problems(payload, chosen, logins_from(payload))
    if problems:
        return jsonify({"ok": False, "problems": problems[:12]}), 400
    return jsonify({"ok": True, "notes": notes, "switches": [
        {"name": s["name"] or s["address"], "address": s["address"],
         "ports": [{"port": p["port"], "line": voicevlan.line_for(p["vlan"]) if p["vlan"] else "",
                    "restart": payload.get("restart") is True or not p["vlan"]} for p in picks[s["address"]]]} for s in chosen]})


@app.post("/api/voice/send")
def voice_send():
    """{"run", "picks", login..., "save", "restart" (the phones, by turning the power off and on), "stop_on_problem",
    "confirm": true}. Followed at /api/config/job."""
    payload = request.json or {}
    with config_lock:
        if config_job.state == "running":
            return jsonify({"ok": False, "problems": [CONFIG_BUSY]}), 409
        picks, chosen, problems, _notes = _picked_phones(payload)
        logins = logins_from(payload)
        problems += _cli_problems(payload, chosen, logins)
        if payload.get("confirm") is not True:
            problems.append(CONFIG_CONFIRM)
        if problems:
            return jsonify({"ok": False, "problems": problems[:12]}), 400
        save = payload.get("save", True) is not False
        everyone = payload.get("restart") is True
        every = [p for here in picks.values() for p in here]
        n, r = sum(bool(p["vlan"]) for p in every), sum(everyone or not p["vlan"] for p in every)
        said = [f"Adding a voice VLAN to {n} port{'' if n == 1 else 's'}"] * bool(n) + [
            f"{'restarting' if n else 'Restarting'} the phones on {r} port{'' if r == 1 else 's'}"] * bool(r)
        job = configchange.Job("voice", f"{' and '.join(said)} on {len(chosen)} switch{'' if len(chosen) == 1 else 'es'}")

        def work(switch, login, timeout):
            here = picks[switch["address"]]
            add = [p for p in here if p["vlan"]]
            return configchange.add_and_restart(switch, login, timeout, save, voicevlan.plan_add(add) if add else None,
                                                [p["port"] for p in here if everyone or not p["vlan"]])
        return _start_config(job, chosen, logins, payload, work, True)


# ---------------------------------------------------------------------------
# Move a switch: put the new building's config in its startup config, so it comes up right after the move
# (moveswitch.py works it out, configchange.py changes the switch). Every step is a config job.
# ---------------------------------------------------------------------------
@app.get("/move")
def move_page():
    return render_template("move.html")


@app.post("/api/move/read")
def move_read():
    """{"address", "example" (a switch that works in the new building, or ""), login...}. Looks only."""
    payload = request.json or {}
    with config_lock:
        if config_job.state == "running":
            return jsonify({"ok": False, "problems": [CONFIG_BUSY]}), 409
        listed = {s["address"]: s for s in load_switches()}
        switch, example = listed.get(str(payload.get("address"))), listed.get(str(payload.get("example")))
        problems = []
        if not switch:
            problems.append("Pick the switch to move.")
        elif switch["type"] != "cisco_ios":
            problems.append("This works on Cisco Catalyst switches only, so far.")
        if payload.get("example") and not example:
            problems.append("The example switch isn't on your switch list. Reload the page.")
        elif example and example is switch:
            problems.append("Pick another switch as the example.")
        elif example and example["type"] != "cisco_ios":
            problems.append("The example has to be a Cisco Catalyst too.")
        chosen = [s for s in (switch, example) if s]
        logins = logins_from(payload)
        problems += _cli_problems(payload, chosen, logins)
        if problems:
            return jsonify({"ok": False, "problems": problems}), 400
        job = configchange.Job("moveread", f"Reading {switch['name'] or switch['address']}. Nothing is changed.")
        return _start_config(job, chosen, logins, payload, moveswitch.read_one, False, keep=False)


def _planned_move(payload):
    """(switch, facts, form, plan, problems) from what was read last and what's typed now. Contacts no switch, but
    pings the new address."""
    job = config_job
    if job.kind != "moveread" or job.state != "done":
        return None, None, None, None, ["Read the switch first."]
    read = {r["address"]: r.get("_facts") for r in job.results}
    address = job.results[0]["address"]
    listed = load_switches()
    switch = next((s for s in listed if s["address"] == address), None)
    if payload.get("address") != address or not switch or not read[address]:
        return None, None, None, None, ["Read the switch first."]
    form, problems = moveswitch.clean_form(payload.get("form"))
    if problems:
        return switch, read[address], form, None, problems
    example = next((f for a, f in read.items() if a != address and f), None)
    plan = moveswitch.build(read[address], form, example)
    now = read[address]["management"]
    if now:
        plan["stops"] += _address_taken(form["ip"], [now["ip"]], listed)
    return switch, read[address], form, plan, []


def _address_taken(ip, own, listed):
    """[why this address can't be used], for one that isn't among the switches' own."""
    if ip in own:
        return []
    other = next((s for s in listed if s["address"].split(":")[0] == ip), None)
    if other:
        return [f"{ip} is already on your switch list, as {other['name'] or other['address']}."]
    return [f"Something already answers at {ip}. Pick a free address."] if moveswitch.answers(ip) else []


@app.post("/api/move/review")
def move_review():
    """{"address", "form"}: what would change, what's in the way, and what to look out for. Sends nothing."""
    _switch, _facts, _form, plan, problems = _planned_move(request.json or {})
    if problems:
        return jsonify({"ok": False, "problems": problems}), 400
    return jsonify({"ok": True, **{k: plan[k] for k in ("stops", "warnings", "removed", "added")}})


@app.post("/api/move/prepare")
def move_prepare():
    """{"address", "form", login..., "confirm": true}: put the new config in the switch's startup config."""
    payload = request.json or {}
    with config_lock:
        if config_job.state == "running":
            return jsonify({"ok": False, "problems": [CONFIG_BUSY]}), 409
        switch, facts, form, plan, problems = _planned_move(payload)
        logins = logins_from(payload)
        if plan:
            problems = plan["stops"] + _cli_problems(payload, [switch], logins)
        if payload.get("confirm") is not True:
            problems = problems + [CONFIG_CONFIRM]
        if problems:
            return jsonify({"ok": False, "problems": problems}), 400
        who = logins[switch["protocol"]].username
        job = configchange.Job("moveprepare", f"Preparing {switch['name'] or switch['address']} to become {form['hostname']} ({form['ip']})")

        def work(sw_, login, timeout):
            r = configchange.prepare_one(sw_, login, timeout, facts, plan, job.log)
            if r["state"] == "prepared" or r.get("_unsure"):
                moveswitch.save_move(MOVES_DIR, sw_, facts, form, plan, who, sure=r["state"] == "prepared")
            return r
        return _start_config(job, [switch], logins, payload, work, True)


@app.get("/api/move/runs")
def move_runs():
    return jsonify({"runs": moveswitch.list_runs(MOVES_DIR), "total": len(saved_items("moves")),
                    "waiting": moveswitch.waiting(MOVES_DIR) + moveswitch.waiting(REPLACE_DIR)})


@app.get("/move/report/<run>")
def move_report(run):
    """What the app changed in the config, line by line, with the don't-save label on top. Made to be printed."""
    _folder, move = moveswitch.load_move(MOVES_DIR, run)
    if not move:
        abort(404)
    return render_template("move_report.html", move=move, changes=moveswitch.changes_of(move),
                           checks=[w for w in move["warnings"] if w not in [m["text"] for m in move.get("manual", [])]],
                           waiting=move["status"] in moveswitch.WAITING)


@app.post("/api/move/<step>")
def move_step(step):
    """ready (is it still prepared?), undo or check (after the move): {"run", login...}; undo needs "confirm": true."""
    return _move_step(MOVES_DIR, step, request.json or {})


def _move_step(where, step, payload):
    """For a saved move, and for a saved replacement (in `where`), which is one with more in it."""
    if step not in ("ready", "undo", "check"):
        abort(404)
    with config_lock:
        if config_job.state == "running":
            return jsonify({"ok": False, "problems": [CONFIG_BUSY]}), 409
        folder, move = moveswitch.load_move(where, payload.get("run"))
        replacing = where == REPLACE_DIR
        if not move:
            return jsonify({"ok": False, "problems": [f"That {'replacement' if replacing else 'move'} isn't saved any more. Reload the page."]}), 404
        if move["status"] == "text" and step != "check":
            return jsonify({"ok": False, "problems": ["This one is only a text file, so there's nothing on the switch to check or undo."]}), 400
        logins = logins_from(payload)
        problems = []
        if step == "check":                    # it only looks, at the address this app prepared; it isn't on the list yet
            switch = {"address": moveswitch.new_address(move), "type": move["type"], "protocol": move["protocol"],
                      "name": move["hostname"], "building": move["building"]}
        else:
            switch = next((s for s in load_switches() if s["address"] == move["old_address"]), None)
            if not switch:
                problems.append(f"{move['old_address']} isn't on your switch list any more.")
        if step == "undo" and payload.get("confirm") is not True:
            problems.append("Confirm it first.")
        if switch:
            problems += _cli_problems(payload, [switch], logins)
        if problems:
            return jsonify({"ok": False, "problems": problems}), 400
        titles = {"ready": f"Checking that {move['old_name']} is still ready", "undo": f"Undoing the {'new config' if replacing else 'move'} of {move['old_name']}",
                  "check": f"Checking {move['hostname']} at {switch['address']}"}
        steps = {"ready": configchange.ready_one, "undo": configchange.undo_one, "check": moveswitch.check_one}

        def work(sw_, login, timeout):
            r = steps[step](sw_, login, timeout, move)
            status = {"undo": {"undone": "undone"}, "ready": {"ran": "prepared"}, "check": {"ran": "moved"}}[step].get(r["state"])
            new = dict(move, status=status or move["status"], **({"after": r["_after"]} if r.get("_after") else {}))
            if new != move:
                moveswitch.write_move(folder, new)
            return r
        return _start_config(configchange.Job(("replace" if replacing else "move") + step, titles[step]), [switch], logins, payload, work, step == "undo",
                             keep=step == "undo")


@app.post("/api/move/list")
def move_list():
    """{"run"}: the switch moved, so change its row on the switch list to the new address, name and place."""
    folder, move = moveswitch.load_move(MOVES_DIR, (request.json or {}).get("run"))
    if not move:
        return jsonify({"ok": False, "problems": ["That move isn't saved any more. Reload the page."]}), 404
    new = moveswitch.new_address(move)
    with switches_lock:
        rows = load_switches()
        row = next((s for s in rows if s["address"] == move["old_address"]), None)
        if not row:
            return jsonify({"ok": False, "problems": [f"{move['old_address']} isn't on your switch list any more."]}), 400
        if any(s["address"] == new and s is not row for s in rows):
            return jsonify({"ok": False, "problems": [f"{new} is already on your switch list."]}), 400
        row.update(address=new, name=move["hostname"], location=move["location"], building=move["building"] or row["building"])
        save_switches(rows)
    moveswitch.write_move(folder, dict(move, status="moved"))
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Replace a switch: an old Catalyst's name, address, VLANs and ports on a new 9300, or an old Dell's (dellread.py) on a 2960
# or a 9300 (replaceswitch.py; "the 9300" below is the new switch, whichever it is). Prepared, checked
# and undone like a move, or saved as a text file.
# ---------------------------------------------------------------------------
@app.get("/replace")
def replace_page():
    return render_template("replace.html")


@app.post("/api/replace/read")
def replace_read():
    """{"address" (the old switch), "new" (the 9300, or "" for a text file), login...}. Looks only."""
    payload = request.json or {}
    with config_lock:
        if config_job.state == "running":
            return jsonify({"ok": False, "problems": [CONFIG_BUSY]}), 409
        listed = {s["address"]: s for s in load_switches()}
        old, new = listed.get(str(payload.get("address"))), listed.get(str(payload.get("new")))
        problems = []
        if not old:
            problems.append("Pick the old switch.")
        if payload.get("new") and not new:
            problems.append("The new switch isn't on your switch list. Reload the page.")
        elif new and new is old:
            problems.append("The old and the new switch are the same one.")
        chosen = [s for s in (old, new) if s]
        if old and old["type"] not in ("cisco_ios", "dell_powerconnect"):
            problems.append("The old switch has to be a Cisco Catalyst or a Dell PowerConnect.")
        if new and new["type"] != "cisco_ios":
            problems.append("The new switch has to be a Cisco Catalyst.")
        logins = logins_from(payload)
        problems += _cli_problems(payload, chosen, logins)
        if problems:
            return jsonify({"ok": False, "problems": problems}), 400

        def look(sw_, login, timeout):
            return (dellread if sw_["type"] == "dell_powerconnect" else moveswitch).read_one(sw_, login, timeout)
        job = configchange.Job("replaceread", f"Reading {' and '.join(s['name'] or s['address'] for s in chosen)}. Nothing is changed.")
        return _start_config(job, chosen, logins, payload, look, False, info={"new": new["address"] if new else ""}, keep=False)


def _replace_facts(payload):
    """(old row, its facts, new row, its facts, problems) from what was read last. The new ones are None for a text file."""
    job, listed = config_job, {s["address"]: s for s in load_switches()}
    address, other = str(payload.get("address")), str(payload.get("new") or "")
    read = {r["address"]: r.get("_facts") for r in job.results} if job.kind == "replaceread" and job.state == "done" else {}
    if set(read) != {a for a in (address, other) if a} or not all(read.values()) or not all(a in listed for a in read):
        return None, None, None, None, ["Read the switches first."]
    return listed[address], read[address], listed.get(other), read.get(other), []


@app.post("/api/replace/ports")
def replace_ports():
    """{"address", "new", "target": {"model", "size", "uplinks"} for a 9300 that wasn't read}: which port goes where."""
    payload = request.json or {}
    _row, old, _new_row, new, problems = _replace_facts(payload)
    if problems:
        return jsonify({"ok": False, "problems": problems}), 400
    rows, ports = replaceswitch.rows_for(old, new, payload.get("target"))
    return jsonify({"ok": True, "rows": rows, "ports": ports})


def _planned_replacement(payload):
    """(old row, old facts, new row, new facts, form, plan, problems). Contacts no switch, but pings a new address."""
    row, old, new_row, new, problems = _replace_facts(payload)
    if problems:
        return None, None, None, None, None, None, problems
    typed = payload.get("form") if isinstance(payload.get("form"), dict) else {}
    where = re.match(r"(?i)^vlan\s*(\d+)$", (old["management"] or {}).get("where", ""))
    form, problems = moveswitch.clean_form(dict(typed, vlans=[], management_vlan=where.group(1) if where else "1"))
    olds = replaceswitch._ports(old["_text"])
    members = max([replaceswitch.port_parts(h[len("interface "):])[1] for h in olds] or [1])
    news = replaceswitch._ports(new["_text"]) if new else replaceswitch.guess_ports(replaceswitch.clean_target(payload.get("target"), members))
    ports, wrong = replaceswitch.clean_map(typed.get("ports"), old, news)
    if problems + wrong:
        return row, old, new_row, new, form, None, problems + wrong
    plan = replaceswitch.build(old, new, form, ports, form["drop_sticky"], payload.get("target") if isinstance(payload.get("target"), dict) and not new else None)
    own = [f["management"]["ip"] for f in (old, new) if f and f["management"]]
    plan["stops"] += _address_taken(form["ip"], own, load_switches())
    return row, old, new_row, new, form, plan, []


@app.post("/api/replace/review")
def replace_review():
    """{"address", "new", "target", "form" (with "ports": [{"old", "new"}])}: what the 9300 would get. Sends nothing."""
    _row, _old, _new_row, new, _form, plan, problems = _planned_replacement(request.json or {})
    if problems:
        return jsonify({"ok": False, "problems": problems[:12]}), 400
    return jsonify({"ok": True, "prepare": bool(new), "text": [configchange.mask_secrets(ln) for ln in plan["text"]],
                    **{k: plan[k] for k in ("stops", "warnings", "removed", "manual")}})


@app.post("/api/replace/text")
def replace_text():
    """The same, saved as a text file to paste or load from USB. Contacts no switch."""
    payload = request.json or {}
    row, old, _new_row, _new, form, plan, problems = _planned_replacement(payload)
    if plan and not problems and _new:                         # only what stops the text file, not what stops preparing the 9300
        plan = replaceswitch.build(old, None, form, replaceswitch.clean_map(payload["form"]["ports"], old, replaceswitch._ports(_new["_text"]))[0], form["drop_sticky"], _new)
    problems = problems or plan["stops"]
    if problems:
        return jsonify({"ok": False, "problems": problems[:12]}), 400
    protocol = payload.get("protocol") if payload.get("protocol") in ("ssh", "telnet") else "ssh"
    folder = replaceswitch.save(REPLACE_DIR, row, old, None, None, form, plan, "", "text", protocol, _new or (payload.get("target") if isinstance(payload.get("target"), dict) else None))
    return jsonify({"ok": True, "run": folder.name})


@app.post("/api/replace/prepare")
def replace_prepare():
    """...plus login and "confirm": true: put the new config in the 9300's startup config."""
    payload = request.json or {}
    with config_lock:
        if config_job.state == "running":
            return jsonify({"ok": False, "problems": [CONFIG_BUSY]}), 409
        row, old, new_row, new, form, plan, problems = _planned_replacement(payload)
        logins = logins_from(payload)
        if plan:
            problems = plan["stops"] + (_cli_problems(payload, [new_row], logins) if new else ["Pick the new switch in step 1 to prepare it."])
        if payload.get("confirm") is not True:
            problems = problems + [CONFIG_CONFIRM]
        if problems:
            return jsonify({"ok": False, "problems": problems[:12]}), 400
        who = logins[new_row["protocol"]].username
        plan["ready"] = "It's ready to take over. Don't save its config (write memory) before the swap."
        job = configchange.Job("replaceprepare", f"Preparing {new_row['name'] or new_row['address']} to replace {row['name'] or row['address']} ({form['ip']})")

        def work(sw_, login, timeout):
            r = configchange.prepare_one(sw_, login, timeout, new, plan, job.log)
            if r["state"] == "prepared" or r.get("_unsure"):
                replaceswitch.save(REPLACE_DIR, row, old, sw_, new, form, plan, who, "prepared" if r["state"] == "prepared" else "unsure")
            return r
        return _start_config(job, [new_row], logins, payload, work, True)


@app.get("/api/replace/runs")
def replace_runs():
    return jsonify({"runs": moveswitch.list_runs(REPLACE_DIR), "total": len(saved_items("replacements"))})


@app.get("/replace/report/<run>")
def replace_report(run):
    """Which port goes where, what's left to do by hand and what to check. Made to be printed and taken to the closet."""
    _folder, move = moveswitch.load_move(REPLACE_DIR, run)
    if not move:
        abort(404)
    said = [m["text"] for m in move["manual"]]
    return render_template("replace_report.html", move=move, checks=[w for w in move["warnings"] if w not in said],
                           waiting=move["status"] in moveswitch.WAITING)


@app.get("/replace/config/<run>")
def replace_config(run):
    folder, move = moveswitch.load_move(REPLACE_DIR, run)
    if not move or not (folder / "config.txt").is_file():
        abort(404)
    return Response((folder / "config.txt").read_bytes(), mimetype="text/plain", headers={"Content-Disposition": 'attachment; filename="config.txt"'})


@app.post("/api/replace/<step>")
def replace_step(step):
    """ready, undo or check: like a move's."""
    return _move_step(REPLACE_DIR, step, request.json or {})


@app.post("/api/replace/list")
def replace_list():
    """{"run"}: the swap is done, so the old switch's row becomes the 9300's, and the 9300's temporary row goes."""
    folder, move = moveswitch.load_move(REPLACE_DIR, (request.json or {}).get("run"))
    if not move:
        return jsonify({"ok": False, "problems": ["That replacement isn't saved any more. Reload the page."]}), 404
    new, was = moveswitch.new_address(move), move["replaces"]["address"]
    with switches_lock:
        rows = load_switches()
        row = next((s for s in rows if s["address"] == was), None)
        if not row:
            return jsonify({"ok": False, "problems": [f"{was} isn't on your switch list any more."]}), 400
        rows = [s for s in rows if s is row or s["address"] != move["old_address"]]
        if any(s["address"] == new and s is not row for s in rows):
            return jsonify({"ok": False, "problems": [f"{new} is already on your switch list."]}), 400
        row.update(address=new, name=move["hostname"], type=move["type"], protocol=move["protocol"], location=move["location"] or row["location"], building=move["building"] or row["building"])
        save_switches(rows)
    moveswitch.write_move(folder, dict(move, status="moved"))
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Network map: every switch in the three-layer model, joined by CDP/LLDP links
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Device tracker: SNMP scans of every switch, compared with the last ones
# ---------------------------------------------------------------------------
def _typed_login(payload):
    """The SNMP login typed in the page. Only known values; empty secrets mean 'use the saved one'."""
    out = {}
    if payload.get("version") in (snmpwalk.V2C, snmpwalk.V3):
        out["version"] = payload["version"]
    if payload.get("auth_protocol") in snmpwalk.AUTH:
        out["auth_protocol"] = payload["auth_protocol"]
    if payload.get("priv_protocol") in snmpwalk.PRIV:
        out["priv_protocol"] = payload["priv_protocol"]
    for key in ("username", *tracker.SECRETS):
        value = payload.get(key)
        if isinstance(value, str) and value and len(value) <= 128:
            out[key] = value if key != "username" else value.strip()
    return out


def _tracker_login(payload, settings):
    """(creds, problems)"""
    try:
        creds = tracker.credentials(settings, _typed_login(payload))
    except Exception as exc:                                    # noqa: BLE001 - Credential Manager trouble
        return None, [f"Couldn't read the saved SNMP login: {exc}"]
    return creds, tracker.missing_login(creds)


def _saved_secrets():
    try:
        return tracker.saved_secrets(), ""
    except Exception as exc:                                    # noqa: BLE001
        return {name: False for name in tracker.SECRETS}, str(exc)


@app.get("/tracker")
def tracker_page():
    return render_template("tracker.html")


@app.get("/api/tracker/setup")
def tracker_setup():
    saved, problem = _saved_secrets()
    log = ""
    if TRACKER.last_log.exists():
        lines = TRACKER.last_log.read_text(encoding="utf-8", errors="replace").splitlines()
        log = {"when": datetime.fromtimestamp(TRACKER.last_log.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
               "lines": lines[-12:]}
    return jsonify({"settings": TRACKER.settings(), "saved": saved, "store_problem": problem,
                    "schedule": tracker.schedule_status(), "auth": list(snmpwalk.AUTH), "priv": list(snmpwalk.PRIV),
                    "switches": len(load_switches()), "last_log": log,
                    "history": len(TRACKER.history().get("devices", {}))})


def _int_setting(payload, key, low, high, problems, label):
    if key not in payload:
        return None
    try:
        value = int(payload[key])
        if not low <= value <= high:
            raise ValueError
        return value
    except (TypeError, ValueError):
        problems.append(f"{label} must be a whole number from {low} to {high}.")
        return None


@app.post("/api/tracker/setup")
def tracker_setup_save():
    """Save the SNMP settings; passwords and the community string go to Windows Credential Manager."""
    payload = request.json or {}
    settings, problems = TRACKER.settings(), []
    typed = _typed_login(payload)
    for key in ("version", "auth_protocol", "priv_protocol"):
        if key in typed:
            settings[key] = typed[key]
    if "username" in payload:
        settings["username"] = str(payload.get("username") or "").strip()[:64]
    for key, low, high, label in (("missing_after", 1, 30, "Missing after"), ("busy_limit", 2, 1000, "Busy port limit"),
                                  ("keep_days", 7, 3650, "Keep scans for"), ("forget_days", 30, 3650, "Forget after"),
                                  ("parallel", 1, 50, "Switches at once"), ("timeout", 1, 30, "Timeout")):
        value = _int_setting(payload, key, low, high, problems, label)
        if value is not None:
            settings[key] = value
    if "dhcp_servers" in payload:
        servers, bad = tracker.parse_servers(payload.get("dhcp_servers"))
        problems += bad
        settings["dhcp_servers"] = ", ".join(servers)
    if problems:
        return jsonify({"ok": False, "problems": problems}), 400
    TRACKER.save_settings(settings)
    try:
        for name in tracker.SECRETS:
            if typed.get(name):
                tracker.save_secret(name, typed[name])
    except Exception as exc:                                    # noqa: BLE001
        return jsonify({"ok": False, "problems": [f"Settings saved, but the login couldn't be saved in Windows "
                                                  f"Credential Manager: {exc}"]}), 500
    saved, _ = _saved_secrets()
    return jsonify({"ok": True, "settings": settings, "saved": saved})


@app.post("/api/tracker/forget")
def tracker_forget():
    try:
        tracker.forget_secrets()
    except Exception as exc:                                    # noqa: BLE001
        return jsonify({"ok": False, "problems": [str(exc)]}), 500
    saved, _ = _saved_secrets()
    return jsonify({"ok": True, "saved": saved})


@app.post("/api/tracker/test")
def tracker_test():
    payload = request.json or {}
    chosen = [s for s in load_switches() if s["address"] == payload.get("address")]
    if not chosen:
        return jsonify({"ok": False, "problems": ["Pick a switch from your list."]}), 400
    settings = TRACKER.settings()
    creds, problems = _tracker_login(payload, settings)
    if problems:
        return jsonify({"ok": False, "problems": problems}), 400
    return jsonify(tracker.test_switch(chosen[0], creds, settings))


@app.post("/api/tracker/dhcp-test")
def tracker_dhcp_test():
    """Ask the DHCP servers typed in the page for their leases, as the Windows user running the app."""
    servers, problems = tracker.parse_servers((request.json or {}).get("servers"))
    if problems or not servers:
        return jsonify({"ok": False, "problems": problems or ["Enter a DHCP server name."]}), 400
    leases, problem = tracker.read_dhcp(servers)
    return jsonify({"ok": bool(leases) or not problem, "leases": len(leases), "problem": problem})


@app.post("/api/tracker/run")
def tracker_run():
    global tracker_job
    payload = request.json or {}
    with tracker_lock:
        if tracker_job.state == "running":
            return jsonify({"ok": False, "problems": ["A scan is already running."]}), 409
        switches = load_switches()
        if not switches:
            return jsonify({"ok": False, "problems": ["The switch list is empty. Add switches on the Port Analyzer "
                                                      "page first."]}), 400
        settings = TRACKER.settings()
        creds, problems = _tracker_login(payload, settings)
        if problems:
            return jsonify({"ok": False, "problems": problems}), 400
        if not TRACKER.lock():
            return jsonify({"ok": False, "problems": ["A scan is already running (the daily one, probably). "
                                                      "Wait for it to finish."]}), 409
        tracker_job = analyzer.Job()
        threading.Thread(target=_tracker_scan, args=(tracker_job, switches, creds, settings), daemon=True).start()
    return jsonify({"ok": True})


def _tracker_scan(job, switches, creds, settings):
    try:
        tracker.run_scan(job, TRACKER, switches, creds, settings, source="manual")
    finally:
        TRACKER.unlock()


@app.post("/api/tracker/stop")
def tracker_stop():
    tracker_job.stop_requested.set()
    tracker_job.log("Stopping after the switches already in progress finish...", "warn")
    return jsonify({"ok": True})


@app.get("/api/tracker/job")
def tracker_job_status():
    snap = tracker_job.snapshot(int(request.args.get("since", 0)))
    if snap["state"] != "running":
        other = TRACKER.progress()               # the daily scan runs in its own window: what it last wrote
        if other and other.get("state") == "running" and other.get("source") == "scheduled" \
                and time.time() - float(other.get("updated", 0)) < 30:
            snap["scheduled"] = {"progress": other.get("progress", {}), "started": other.get("started")}
    return jsonify(snap)


@app.get("/api/tracker/runs")
def tracker_runs():
    return jsonify({"runs": portdocs.list_runs(TRACKER.scans, 40), "total": len(saved_items("tracker"))})


@app.get("/tracker/view/<run>")
def tracker_view(run):
    folder = portdocs.run_folder(TRACKER.scans, run)
    if folder is None or not (folder / "scan.json").exists():
        abort(404)
    data = json.loads((folder / "scan.json").read_text(encoding="utf-8"))
    return render_template("tracker_view.html", data=data, run=run)


@app.get("/tracker/demo")
def tracker_demo_page():
    return render_template("tracker_view.html", data=tracker_demo.run_demo(), run="")


@app.get("/tracker/download/<run>/<kind>")
def tracker_download(run, kind):
    folder = portdocs.run_folder(TRACKER.scans, run)
    if folder is None or kind not in ("devices", "changes"):
        abort(404)
    path = folder / f"{kind}.csv"
    if not path.exists():
        abort(404)
    return Response(path.read_bytes(), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="tracker-{kind}-{run}.csv"'})


@app.get("/api/tracker/schedule")
def tracker_schedule():
    return jsonify(tracker.schedule_status())


@app.post("/api/tracker/schedule")
def tracker_schedule_set():
    """{"on": true, "time": "10:00", "days": "daily"|"weekdays"} or {"on": false}."""
    payload = request.json or {}
    settings = TRACKER.settings()
    if payload.get("on"):
        when, days = str(payload.get("time", "")), payload.get("days")
        if not tracker._TIME.match(when) or days not in ("daily", "weekdays"):
            return jsonify({"ok": False, "problems": ["Pick a time like 10:00, and every day or weekdays."]}), 400
        _creds, missing = _tracker_login({}, settings)
        if missing:
            return jsonify({"ok": False, "problems": ["Save the SNMP login first: the daily scan uses the saved one."]
                            + missing}), 400
        settings.update({"time": when, "days": days})
        TRACKER.save_settings(settings)
        problem = tracker.schedule_on(when, days, APP_DIR)
    else:
        problem = tracker.schedule_off()
    if problem:
        return jsonify({"ok": False, "problems": [problem]}), 500
    return jsonify({"ok": True, "schedule": tracker.schedule_status()})


@app.post("/api/tracker/reset")
def tracker_reset():
    """Forget where every device was (the next scan starts over). Saved scans and CSVs stay."""
    if (request.json or {}).get("confirm") is not True:
        return jsonify({"ok": False, "problems": ["Say you're sure (confirm: true)."]}), 400
    if TRACKER.lock():
        try:
            TRACKER.history_file.unlink(missing_ok=True)
        finally:
            TRACKER.unlock()
        return jsonify({"ok": True})
    return jsonify({"ok": False, "problems": ["A scan is running. Try again when it's done."]}), 409


@app.get("/network")
def network_form():
    return render_template("network_form.html")


@app.post("/api/network/run")
def network_run():
    global net_job
    payload = request.json or {}
    with net_lock:
        if net_job.state == "running":
            return jsonify({"ok": False, "problems": ["A map is already being drawn."]}), 409
        problems = []
        chosen, label = pick_switches(str(payload.get("scope", "")), load_switches())
        if not chosen:
            problems.append("Add your switches on the Port Analyzer page first." if not load_switches()
                            else "No switches match that choice.")
        snmp, logins, more = _read_setup(payload, chosen)
        problems += more
        try:
            also_draw = network.parse_ranges(str(payload.get("also_draw", ""))[:500])
        except ValueError as exc:
            problems.append(str(exc))
        problems = list(dict.fromkeys(problems))
        if problems:
            return jsonify({"ok": False, "problems": problems}), 400
        settings = remember_read("network", read_choice(payload))
        net_job = analyzer.Job()
        threading.Thread(target=network.run_job,
                         args=(net_job, chosen, logins, settings, NETWORK_DIR, DEBUG_DIR, label),
                         kwargs={"also_draw": also_draw, "whole_list": load_switches(), "learn": learn_from_switches,
                                 "snmp": snmp},
                         daemon=True).start()
    return jsonify({"ok": True})


@app.post("/api/network/stop")
def network_stop():
    net_job.stop_requested.set()
    net_job.log("Stopping after the switches already in progress finish...", "warn")
    return jsonify({"ok": True})


@app.get("/api/network/job")
def network_status():
    return jsonify(net_job.snapshot(int(request.args.get("since", 0))))


@app.get("/api/network/pages")
def network_pages():
    return jsonify({"pages": network.list_pages(NETWORK_DIR), "total": len(saved_items("network"))})


@app.get("/network/page/<name>")
def network_page(name):
    pages = (NETWORK_DIR / "pages").resolve()
    path = (pages / name).resolve()
    if path.parent != pages or not path.is_file() or not re.fullmatch(r"network-\d{8}-\d{6}\.html", name):
        abort(404)
    return Response(path.read_text(encoding="utf-8"), mimetype="text/html")


# The latest map's ideas for the switch list: switches it found that aren't on it, and ones that seem to have moved
def _list_index(rows):
    return {r["address"].lower() for r in rows}, {r["name"].lower(): r for r in rows if r.get("name")}


def _annotated_suggestions():
    found = network.load_suggestions(NETWORK_DIR)
    if not found:
        return None
    addresses, names = _list_index(load_switches())
    for item in found.get("add", []):
        same_name = names.get(item["name"].lower())
        item["status"] = ("on_list" if item["address"].lower() in addresses
                          else "name_on_list" if same_name else "new")
        item["listed_as"] = same_name["address"] if same_name else ""
    for item in found.get("fix", []):
        item["status"] = ("done" if item["new"].lower() in addresses and item["old"].lower() not in addresses
                          else "taken" if item["new"].lower() in addresses
                          else "gone" if item["old"].lower() not in addresses else "ready")
    for item in found.get("gone", []):
        item["status"] = "on_list" if item["address"].lower() in addresses else "gone"
    return found


@app.get("/api/network/suggestions")
def network_suggestions():
    return jsonify({"suggestions": _annotated_suggestions(), "types": sw.TYPES})


@app.post("/api/network/suggestions/apply")
def network_suggestions_apply():
    """Add the found switches you ticked, and change the addresses you ticked. Only what the latest map suggested,
    and never something that would clash with the list: an address or a name that's already on it."""
    payload = request.json or {}
    found = network.load_suggestions(NETWORK_DIR) or {}
    offered_add = {i["address"]: i for i in found.get("add", [])}
    offered_fix = {(i["old"], i["new"]) for i in found.get("fix", [])}
    settings = load_settings()
    added, fixed, skipped = [], [], []
    with switches_lock:
        rows = load_switches()
        addresses, names = _list_index(rows)
        for want in payload.get("add") or []:
            item = offered_add.get(str((want or {}).get("address", "")))
            if not item:
                continue
            vtype = sw.clean_type(str(want.get("type", item["type"]) or ""))     # (you can change the type it guessed)
            if not vtype:
                skipped.append(f"{item['name']} ({item['address']}): pick its type.")
                continue
            if item["address"].lower() in addresses:
                skipped.append(f"{item['name']} ({item['address']}): that address is already on your list.")
                continue
            if item["name"].lower() in names:
                skipped.append(f"{item['name']} ({item['address']}): a switch called {item['name']} is already on your "
                               f"list, at {names[item['name'].lower()]['address']}.")
                continue
            same_type = [r["protocol"] for r in rows if r["type"] == vtype]       # how you reach this kind of switch
            protocol = max(set(same_type), key=same_type.count) if same_type else \
                sw.clean_protocol(settings.get("default_protocol")) or "telnet"
            building = " ".join(str(want.get("building", item.get("building", ""))).split())[:80]
            rows.append({"address": item["address"], "type": vtype, "protocol": protocol, "building": building,
                         "location": "", "name": item["name"][:80]})
            addresses.add(item["address"].lower())
            names[item["name"].lower()] = rows[-1]
            added.append(item["name"])
        for want in payload.get("fix") or []:
            old, new = str((want or {}).get("old", "")), str((want or {}).get("new", ""))
            if (old, new) not in offered_fix:
                continue
            row = next((r for r in rows if r["address"].lower() == old.lower()), None)
            if row is None:
                skipped.append(f"{old} isn't on your list any more.")
            elif new.lower() in addresses:
                skipped.append(f"{new} is already on your list, so {row['name'] or old} wasn't changed to it.")
            else:
                row["address"] = new
                addresses.discard(old.lower())
                addresses.add(new.lower())
                fixed.append(f"{row['name'] or new}: {old} -> {new}")
        if added or fixed:
            save_switches(rows)
    return jsonify({"ok": True, "added": added, "fixed": fixed, "skipped": skipped,
                    "suggestions": _annotated_suggestions()})


@app.get("/network/demo")
def network_demo():
    _, html, _ = network.run_demo()
    return Response(html, mimetype="text/html")


@app.get("/api/network/layers")
def network_layers():
    return jsonify({"ok": True, "layers": network.load_overrides(NETWORK_DIR)})


@app.post("/api/network/layer")
def network_set_layer():
    """Someone picked a switch's layer on the map (or put it back to automatic)."""
    payload = request.json or {}
    node_id, layer = str(payload.get("id", "")).strip(), str(payload.get("layer", "")).strip()
    if not node_id or len(node_id) > 200 or layer not in ("",) + network.LAYERS:
        return jsonify({"ok": False, "problems": ["That isn't a switch and a layer."]}), 400
    return jsonify({"ok": True, "layers": network.save_override(NETWORK_DIR, node_id, layer)})


# ---------------------------------------------------------------------------
# Start-up
# ---------------------------------------------------------------------------
BROWSER_BLOCKED_PORTS = {5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6697, 10080}


def free_port(start):
    for port in range(start, start + 20):
        if port in BROWSER_BLOCKED_PORTS:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    sys.exit(f"No free port between {start} and {start + 19}.")


def main():
    global PORT
    PORT = free_port(PORT)
    url = f"http://127.0.0.1:{PORT}"
    print(f"\n  {features.NAME} is running at {url}")
    print("  Keep this window open while you use it. Close it to stop the app.\n")
    if not os.environ.get("PA_NO_BROWSER"):
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    said = tracker.fix_schedule(TRACKER.settings(), APP_DIR)
    if said:
        print("  " + said)
    from waitress import serve
    try:
        serve(app, host="127.0.0.1", port=PORT, threads=8)
    except KeyboardInterrupt:
        print("\n  Stopped.")


if __name__ == "__main__":
    main()
