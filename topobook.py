"""Every switch's front-panel drawing in one document: a page to print, and the same thing as a PDF.

Reads each switch over read-only SNMP and draws it like Stack topology does (topology.build_stack_snmp). With a
login typed for the run, it logs in only to the Cisco Catalyst and Dell switches SNMP couldn't read.

The PDF is made by the browser already on the PC (Microsoft Edge, or Chrome), run without a window on a page this
module saved. That page has no scripts and loads nothing. With no such browser, the page itself can be printed.

What a run saves (data/topology/all/<YYYYMMDD-HHMMSS>/): bw.html, color.html, bw.pdf, color.pdf, run.json.
No port configs and no logins are in any of them.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

import analyzer
import portdocs
import switches as sw
import topology

STYLES = {"bw": "Black and white", "color": "Color"}
PDF_TIMEOUT = 600                    # seconds: a big network is a few hundred pages
NO_WINDOW = 0x08000000               # Windows: don't flash a console window


# ---------------------------------------------------------------------------
# Reading one switch
# ---------------------------------------------------------------------------
def _where(switch, snmp_location=""):
    building, location = switch.get("building") or "", switch.get("location") or snmp_location or ""
    return ", ".join(x for x in (building, location) if x)


def _result(switch, data=None, problem="", hostname="", location="", read_by="SNMP"):
    name = switch.get("name") or hostname or ""
    return {"address": switch["address"], "name": name, "building": switch.get("building") or "",
            "location": switch.get("location") or location or "", "type": switch["type"], "data": data,
            "problem": problem, "hostname": hostname, "snmp_location": location, "read_by": read_by}


def draw_snmp(switch, snmp, months, data_dir, debug_dir=None):
    """Read one switch over SNMP and draw it. Never raises: a failure is the result's "problem"."""
    import snmpread
    facts = snmpread.read(switch, snmp["creds"], snmp["settings"])
    hostname, location = facts.get("name") or "", facts.get("location") or ""
    if facts.get("problem"):
        return _result(switch, problem=facts["problem"], hostname=hostname, location=location)
    address = switch["address"]
    try:
        data, history = topology.build_stack_snmp(facts, address, months, topology.load_history(data_dir, address),
                                                  where=_where(switch, location))
        topology.save_history(data_dir, address, history)
    except Exception as exc:                                      # noqa: BLE001 - one switch never stops a run
        if debug_dir:
            snmpread.save_debug(debug_dir, facts)
        text = str(exc) if isinstance(exc, ValueError) else sw.friendly_error(exc)
        return _result(switch, problem=text, hostname=hostname, location=location)
    return _result(switch, data=data, hostname=hostname, location=location)


def draw_cli(switch, login, months, timeout, data_dir):
    """Log in (show commands only) and draw it. Never raises. Only for topology.VENDORS."""
    address = switch["address"]
    try:
        data = topology.draw_topology(address, switch["protocol"], login, months, timeout, data_dir,
                                      where=_where(switch), progress=lambda msg: None, vendor=switch["type"])
    except Exception as exc:                                      # noqa: BLE001 - one switch never stops a run
        text = str(exc) if isinstance(exc, ValueError) else sw.friendly_error(exc)
        return _result(switch, problem=text, read_by="Login")
    hostname = data["hostname"] if data["hostname"] != address else ""
    return _result(switch, data=data, hostname=hostname, read_by="Login")


# ---------------------------------------------------------------------------
# The document
# ---------------------------------------------------------------------------
def _natural(text):
    return [(0, int(t), "") if t.isdigit() else (1, 0, t.lower()) for t in re.findall(r"\d+|\D+", text or "")]


def in_order(results):
    """By building, location, then name, so a printed set is in walking order. No building goes last."""
    return sorted(results, key=lambda r: (not r["building"], _natural(r["building"]), _natural(r["location"]),
                                          _natural(r["name"]), _natural(r["address"])))


def _page_style():
    """topology.html's own styles with its print rules always on, so a switch looks the same here as on the
    sheet its own page prints, and on the screen as on paper."""
    text = (topology.TEMPLATE_DIR / "topology.html").read_text(encoding="utf-8")
    style = re.search(r"<style>(.*?)</style>", text, re.S).group(1)
    return style.replace("@media print", "@media all").replace("(prefers-color-scheme: dark)", "not all")


def _groups(member):
    """The member's ports as blocks of 12: [{cols, top, bottom}], odd ports over even ones like the real switch."""
    ports, n = member["ports"], member["port_count"]
    size, out = 12 if n >= 24 else n, []
    for g in range(0, n, size):
        block = (ports[g:g + size] + [None] * size)[:size + size % 2]
        out.append({"cols": len(block) // 2, "top": block[0::2], "bottom": block[1::2]})
    return out


def _cables(member):
    out = []
    for sp in member.get("stack_ports") or []:
        if sp["status"]:
            ok = sp["status"].upper() == "OK"
            to = f" to Switch {sp['neighbor']}" if sp["neighbor"].isdigit() else " OK"
            out.append(f"port {sp['port']}{to if ok else ' DOWN'}")
    return ", ".join(out)


def _vlan_label(vlan, names):
    text = {"trunk": "Trunk", "routed": "Routed"}.get(vlan, f"VLAN {vlan}")
    return f"{text} · {names[vlan]}" if names.get(vlan) else text


def _color(slot):
    return f"var(--v-{slot})" if slot == "other" else "var(--v-trunk)" if slot in ("trunk", "routed") else f"var(--v{slot})"


def _vlan_key(data):
    """The color sheet's key: [{color, label, count}], with every VLAN past the 8th as one 'Other'."""
    names, key, other = data.get("vlan_names") or {}, [], []
    for v in data["vlans"]:
        if v["slot"] == "other":
            other.append(v)
        else:
            key.append({"color": _color(v["slot"]), "label": _vlan_label(v["vlan"], names), "count": v["count"]})
    if other:
        key.append({"color": _color("other"), "label": f"Other ({', '.join(v['vlan'] for v in other)})",
                    "count": sum(v["count"] for v in other)})
    return key


def _title(result, color):
    """What to call the switch. The color set is for sharing, so it never shows a management address."""
    data = result.get("data")
    names = [data["hostname"] if data else "", result["name"], result["hostname"]]
    name = next((n for n in names if n and n != result["address"]), "")
    return name or ("Switch with no name" if color else result["address"])


def render_book(results, scope, months, style="bw", created=None):
    """The whole document as one HTML page: a contents page, then every switch on its own page(s)."""
    color = style == "color"
    if color:                                             # "every switch in B" is fine; a management address isn't
        scope = re.sub(r"\s*\(?\b\d{1,3}(?:\.\d{1,3}){3}\b\)?", "", scope).strip() or "one switch"
    results = in_order(results)
    sheets, missing = [], []
    for r in results:
        if not r["data"]:
            missing.append({"title": _title(r, color), "address": r["address"], "building": r["building"],
                            "location": r["location"], "problem": r["problem"]})
            continue
        d = r["data"]
        sheets.append({"id": f"s{len(sheets) + 1}", "n": len(sheets) + 1, "title": _title(r, color), "data": d,
                       "address": r["address"], "building": r["building"], "location": r["location"],
                       "kind": topology.SNMP_VENDORS.get(r["type"], r["type"]),
                       "slot": {v["vlan"]: v["slot"] for v in d["vlans"]}, "key": _vlan_key(d),
                       "members": [dict(m, groups=_groups(m), cables=_cables(m) if len(d["members"]) > 1 else "")
                                   for m in d["members"]]})
    env = Environment(loader=FileSystemLoader(str(topology.TEMPLATE_DIR)), autoescape=select_autoescape(["html"]))
    return env.get_template("topology_all.html").render(
        sheets=sheets, missing=missing, color=color, scope=scope, months=months, style=_page_style(),
        created=(created or datetime.now()).strftime("%Y-%m-%d %H:%M"))


# ---------------------------------------------------------------------------
# HTML -> PDF, with the browser that's already on the PC
# ---------------------------------------------------------------------------
def find_browser():
    """Microsoft Edge (on every Windows 10/11 PC), else Chrome. None when there's neither."""
    for base in ("ProgramFiles(x86)", "ProgramFiles", "ProgramW6432", "LOCALAPPDATA"):
        root = os.environ.get(base)
        if not root:
            continue
        for tail in (("Microsoft", "Edge", "Application", "msedge.exe"), ("Google", "Chrome", "Application", "chrome.exe")):
            path = Path(root).joinpath(*tail)
            if path.is_file():
                return str(path)
    for name in ("microsoft-edge", "google-chrome", "chromium", "chromium-browser"):
        if shutil.which(name):
            return shutil.which(name)
    return None


def _whole_pdf(path):
    """The browser has finished writing it."""
    try:
        with open(path, "rb") as f:
            if f.read(5) != b"%PDF-":
                return False
            f.seek(max(0, path.stat().st_size - 1024))
            return b"%%EOF" in f.read()
    except OSError:
        return False


def make_pdf(html_path, pdf_path, browser=None, timeout=PDF_TIMEOUT):
    """Print a saved page to a PDF. '' when it worked, or what went wrong. The PDF appears only when it's whole."""
    browser = browser or find_browser()
    if not browser:
        return "Microsoft Edge or Chrome wasn't found on this PC."
    html_path, pdf_path = Path(html_path).resolve(), Path(pdf_path).resolve()
    part = pdf_path.with_suffix(".part.pdf")
    profile = tempfile.mkdtemp(prefix="pa-pdf-")          # its own profile: the user's open browser isn't touched
    try:
        subprocess.run([browser, "--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                        "--disable-extensions", f"--user-data-dir={profile}", "--no-pdf-header-footer",
                        "--generate-pdf-document-outline", f"--print-to-pdf={part}", html_path.as_uri()],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=timeout, creationflags=NO_WINDOW if os.name == "nt" else 0)
        for _ in range(20):                               # Edge can return a moment before the file is written
            if _whole_pdf(part):
                os.replace(part, pdf_path)
                return ""
            time.sleep(0.5)
        return "The browser didn't make a PDF. This PC's settings may not allow it to run without a window."
    except subprocess.TimeoutExpired:
        return f"The browser took longer than {timeout // 60} minutes, so it was stopped."
    except OSError as exc:
        return f"The browser couldn't be started: {exc.strerror or exc}"
    finally:
        shutil.rmtree(profile, ignore_errors=True)
        try:
            part.unlink()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# A run over many switches, reported through an analyzer.Job
# ---------------------------------------------------------------------------
def save_run(out_dir, results, scope, months, log=lambda msg, level="info": None):
    """Write both pages, both PDFs and a summary. Returns (the run's folder, the summary)."""
    created = datetime.now()
    folder = Path(out_dir) / created.strftime("%Y%m%d-%H%M%S")
    folder.mkdir(parents=True, exist_ok=True)
    pdfs, problem = [], ""
    for style, label in STYLES.items():
        page = folder / f"{style}.html"
        page.write_text(render_book(results, scope, months, style, created), encoding="utf-8")
        if problem:
            continue                                      # the second one would fail the same way
        log(f"Making the {label.lower()} PDF...")
        problem = make_pdf(page, folder / f"{style}.pdf")
        if not problem:
            pdfs.append(style)
    if problem:
        log(f"Couldn't make the PDF: {problem} Open the page and print it instead.", "warn")
    drawn = [r for r in results if r["data"]]
    run = {"created": created.strftime("%Y-%m-%d %H:%M"), "scope": scope, "switches": len(drawn),
           "logged_in": sum(r["read_by"] == "Login" for r in drawn), "pdfs": pdfs, "pdf_problem": problem,
           "failed": [{"name": _title(r, False), "address": r["address"], "problem": r["problem"]}
                      for r in in_order(results) if not r["data"]]}
    (folder / "run.json").write_text(json.dumps(run, indent=2), encoding="utf-8")
    return folder, run


def list_runs(out_dir, limit=20):
    return portdocs.list_runs(out_dir, limit)


def run_folder(out_dir, run):
    return portdocs.run_folder(out_dir, run)


def _switches(n):
    return f"{n} switch{'' if n == 1 else 'es'}"


def _log_result(job, r, will_log_in=False):
    name = _title(r, False)
    where = name if name == r["address"] else f"{name} ({r['address']})"
    how = " after logging in" if r["read_by"] == "Login" else ""
    if r["problem"]:
        job.log(f"Couldn't draw {where}{how}: {r['problem']}" + (" It will be logged into next." if will_log_in else ""),
                "warn" if will_log_in else "error")
        return
    s, n = r["data"]["summary"], len(r["data"]["members"])
    units = r["data"].get("units") or "members"
    job.log(f"{where}{how}: drawn, {n} {units[:-1] if n == 1 else units}, {s['total']} ports.")


def run_job(job, chosen, snmp, settings, months, data_dir, debug_dir, scope_label, learn=None, logins=None):
    """Draw the chosen switches over SNMP (snmp = {"creds", "settings"}) into one document. With `logins`
    ({"telnet": Login, "ssh": Login}, typed for this run), log in to the ones SNMP couldn't draw, and only those."""
    job.state = "running"
    try:
        job.progress = {"done": 0, "total": len(chosen)}
        job.log("Reading over SNMP first; logging in only to the switches SNMP can't read." if logins
                else "Reading over SNMP (no logins).")
        job.log(f"Drawing {scope_label}...")
        workers = int(settings.get("parallel", 10))
        results = []

        def can_log_in(r):
            return bool(logins) and bool(r["problem"]) and r["type"] in topology.VENDORS

        def one(switch):
            return None if job.stop_requested.is_set() else draw_snmp(switch, snmp, months, data_dir, debug_dir)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            for fut in as_completed([pool.submit(one, s) for s in chosen]):
                r = fut.result()
                job.progress["done"] += 1
                if r is not None:
                    results.append(r)
                    _log_result(job, r, can_log_in(r))

        again = [r for r in results if can_log_in(r)]
        if again and not job.stop_requested.is_set():
            job.log(f"Logging in to {_switches(len(again))} SNMP couldn't read (show commands only)...")
            job.progress["total"] += len(again)
            by_address = {s["address"]: s for s in chosen}
            timeout = int(settings.get("timeout", 20))

            def login_one(old):
                if job.stop_requested.is_set():
                    return old, None
                switch = by_address[old["address"]]
                return old, draw_cli(switch, logins[switch["protocol"]], months, timeout, data_dir)

            with ThreadPoolExecutor(max_workers=workers) as pool:
                for fut in as_completed([pool.submit(login_one, r) for r in again]):
                    old, new = fut.result()
                    job.progress["done"] += 1
                    if new is None:
                        continue
                    if new["problem"]:
                        new["problem"] = f"Over SNMP: {old['problem']} Logging in: {new['problem']}"
                    results[results.index(old)] = new
                    _log_result(job, new)

        if job.stop_requested.is_set():
            job.state = "stopped"
            job.log("Stopped. Nothing was saved.", "warn")
            return
        drawn = [r for r in results if r["data"]]
        analyzer.share_learned(job, learn, {r["address"]: {"name": r["hostname"], "location": r["snmp_location"]}
                                            for r in results})
        if not drawn:
            job.state = "failed"
            job.log("No switch could be drawn, so there's nothing to save.", "error")
            return
        folder, run = save_run(Path(data_dir) / "all", results, scope_label, months, job.log)
        job.report_file = folder
        by_login = f" ({run['logged_in']} by logging in)" if run["logged_in"] else ""
        job.log(f"Done. {_switches(run['switches'])} drawn{by_login}"
                + (f", {len(run['failed'])} couldn't be (listed on the first page)." if run["failed"] else "."), "done")
        job.state = "done"
    except Exception as exc:                                      # noqa: BLE001
        job.state = "failed"
        job.log(f"The run stopped with an error: {sw.friendly_error(exc)}", "error")


# ---------------------------------------------------------------------------
# A made-up network (/topology/all/demo), so the document can be seen without reading anything
# ---------------------------------------------------------------------------
def demo_results(months=6):
    cisco = topology.run_demo(months, save=False)[0]
    dell = topology.run_demo(months, save=False, vendor="dell_powerconnect")[0]

    def one(address, building, location, vendor, data=None, problem=""):
        data = data and dict(data, where=f"{building}, {location}")
        return _result({"address": address, "type": vendor, "building": building, "location": location}, data, problem,
                       hostname=data["hostname"] if data else "")

    return [one("10.0.40.11", "M Building", "1st floor closet", "cisco_ios", cisco),
            one("10.0.44.10", "E Building", "4th floor closet", "dell_powerconnect", dell),
            one("10.0.44.12", "E Building", "2nd floor closet", "aruba_mas",
                problem="No answer from 10.0.44.12 over SNMP. Is this PC allowed in its SNMP access list?")]


def run_demo(style="bw"):
    return render_book(demo_results(), "a made-up network", 6, style)
