"""
"Every switch in one PDF" test: Nexus and Aruba front panels, the document (order, contents, black and white and
color, no addresses in the color one), making the PDF, and a full run through the web app over made-up SNMP tables,
with a login only to the switches SNMP couldn't read.

    python tests/test_topobook.py
"""

import ast
import os
import re
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("PA_DATA_DIR", tempfile.mkdtemp(prefix="pa-book-test-"))

import topobook as B  # noqa: E402
import topology  # noqa: E402
import snmp_fakes as F  # noqa: E402
import app as webapp  # noqa: E402
from topology_demo import demo_outputs  # noqa: E402

F.install_keyring()          # a pretend Credential Manager: the real one is never read or written
IP = re.compile(r"\b10\.\d+\.\d+\.\d+\b")


def check(label, condition, detail=""):
    print(("  PASS  " if condition else "  FAIL  ") + label + (f"   ({detail})" if detail and not condition else ""))
    return bool(condition)


def facts(kind, names, up=()):
    return {"type": kind, "name": "SW", "uptime_s": 86400 * 400, "ports": {
        n: {"oper": "up" if n in up else "down", "admin": "up", "vlan": "10", "description": ""} for n in names}}


def panels():
    ok = True
    print("\nNexus and Aruba front panels")
    names = [f"Eth1/{i}" for i in range(1, 49)] + [f"Eth101/1/{i}" for i in range(1, 49)] + ["Eth1/49/1"]
    d, _ = topology.build_stack_snmp(facts("cisco_nxos", names, up=("Eth101/1/3",)), "10.0.0.1")
    ok &= check("a Nexus fabric extender (Eth101/1/x) is drawn as its own member",
                [m["number"] for m in d["members"]] == [1, 101] and d["members"][1]["ports"][2]["up_now"]
                and "FEX" in d["members"][1]["card"] and d["unit"] == "Module" and d["summary"]["total"] == 96, d["summary"])
    d, _ = topology.build_stack_snmp(facts("aruba_mas", [f"GE0/0/{i}" for i in range(48)]), "10.0.0.2")
    nums = [p["num"] for p in d["members"][0]["ports"]]
    ok &= check("an Aruba with ports 0-47: all 48 drawn, starting at 0", nums == list(range(48))
                and d["summary"]["total"] == 48 and not any(p.get("absent") for p in d["members"][0]["ports"]), nums)
    d, _ = topology.build_stack_snmp(facts("aruba_mas", [f"GE0/0/{i}" for i in range(1, 49)]), "10.0.0.2")
    ok &= check("one numbered 1-48 starts at 1", [p["num"] for p in d["members"][0]["ports"]] == list(range(1, 49)))
    ok &= check("a Catalyst's network module (Gi1/1/1) is still not a front-panel port",
                topology.port_position("Gi1/1/1") == ("Gi", 1, 1, 1))
    return ok


def document():
    ok = True
    print("\nThe document")
    results = B.demo_results()
    bw = B.render_book(results, "every switch (3)", 6, "bw")
    color = B.render_book(results, "M1-IDF (10.0.40.11)", 6, "color")
    total = sum(r["data"]["summary"]["total"] for r in results if r["data"])
    for label, html in (("black and white", bw), ("color", color)):
        tiles = re.findall(r'<div class="port[^"]*" data-act="\w+" data-slot="\w+">[^<]+</div>', html)
        ok &= check(f"{label}: every port of every switch is a box", len(tiles) == total, f"{len(tiles)} of {total}")
        ok &= check(f"{label}: one sheet a switch, with a link to it", html.count('class="sheet"') == 2
                    and 'href="#s1"' in html and 'id="s2"' in html and "Sheet 2 of 2" in html)
        ok &= check(f"{label}: no scripts, nothing loaded", "<script" not in html and "http" not in html.replace(
            "http://www.w3.org", "") and 'src="' not in html)
        ok &= check(f"{label}: the print rules are always on", "@media print" not in html and "@page" in html)
    ok &= check("each stack member says which switch it's part of", bw.count('class="bk-of">of DEMO-') == 5)
    ok &= check("the switch that wasn't drawn is on the first page, with why",
                "Not drawn" in bw and "No answer from 10.0.44.12" in bw)
    ok &= check("color: no management address anywhere", not IP.search(color), IP.findall(color)[:3])
    ok &= check("color: a VLAN key, and body.print-color", "STAFF-DATA" in color and 'class="print-color"' in color)
    r = [B._result({"address": a, "type": "cisco_ios", "building": b, "name": n}) for a, b, n in (
        ("10.0.0.9", "", "Z"), ("10.0.0.1", "M", "M10-IDF"), ("10.0.0.2", "M", "M2-IDF"), ("10.0.0.3", "C", "C1"))]
    ok &= check("in walking order: building, then name with numbers in order; no building last",
                [x["name"] for x in B.in_order(r)] == ["C1", "M2-IDF", "M10-IDF", "Z"])
    nasty = B.demo_results()[:1]
    nasty[0]["data"] = dict(nasty[0]["data"], hostname="<script>x</script>")
    ok &= check("a switch's text can't add HTML", "<script" not in B.render_book(nasty, "x", 6))
    return ok


def pdfs():
    ok = True
    print("\nMaking the PDF")
    d = Path(tempfile.mkdtemp(prefix="pa book "))            # a space in the path
    (d / "bw.html").write_text(B.run_demo(), encoding="utf-8")
    real = B.find_browser
    B.find_browser = lambda: None
    ok &= check("no browser: says so, and leaves no file", "wasn't found" in B.make_pdf(d / "bw.html", d / "bw.pdf")
                and not (d / "bw.pdf").exists())
    B.find_browser = real
    ok &= check("a browser that can't start: says so", "couldn't be started" in B.make_pdf(d / "bw.html", d / "bw.pdf",
                                                                                          browser=str(d / "none.exe")))
    (d / "half.pdf").write_bytes(b"%PDF-1.4 cut off")
    ok &= check("a half-written PDF doesn't count", not B._whole_pdf(d / "half.pdf"))
    if real():
        problem = B.make_pdf(d / "bw.html", d / "bw.pdf")
        pages = len(re.findall(rb"/Type\s*/Page\b", (d / "bw.pdf").read_bytes())) if not problem else 0
        ok &= check("Edge/Chrome makes it: contents page + one page a switch", problem == "" and pages == 3,
                    f"{problem} {pages}")
        ok &= check("it's small (text shadows would make it 1 MB)", (d / "bw.pdf").stat().st_size < 400000,
                    (d / "bw.pdf").stat().st_size)
        ok &= check("nothing half-made is left", sorted(p.name for p in d.iterdir()) == ["bw.html", "bw.pdf", "half.pdf"])
    else:
        print("  SKIP  no Edge or Chrome here")
    return ok


def _run(client, base, body):
    r = client.post("/api/topologies/run", json=body, **base)
    if r.status_code != 200:
        return r.json, []
    started = time.time()
    while client.get("/api/topologies/job", **base).json["state"] == "running" and time.time() - started < 120:
        time.sleep(0.1)
    job = client.get("/api/topologies/job", **base).json
    log = [ln["msg"] for ln in job["lines"]]
    for m in log:
        print("    " + m)
    return job, log


def web():
    ok = True
    print("\nThe web page")
    client = webapp.app.test_client()
    base = {"base_url": f"http://127.0.0.1:{webapp.PORT}"}
    ok &= check("the page and both made-up examples open", client.get("/topology/all", **base).status_code == 200
                and b"DEMO-IDF-E3" in client.get("/topology/all/demo", **base).data
                and b"print-color" in client.get("/topology/all/demo?style=color", **base).data)
    ok &= check("Stack topology links to it", b'href="/topology/all"' in client.get("/topology", **base).data)
    ok &= check("a POST that isn't JSON is refused", client.post("/api/topologies/run", data="x", **base).status_code == 415)
    webapp.save_switches([
        {"address": "10.0.40.11", "type": "cisco_ios", "protocol": "telnet", "building": "C", "location": "", "name": "C449"},
        {"address": "10.0.40.12", "type": "aruba_mas", "protocol": "telnet", "building": "M", "location": "", "name": ""},
        {"address": "10.0.40.13", "type": "cisco_ios", "protocol": "telnet", "building": "M", "location": "", "name": "DEAD"},
        {"address": "10.0.40.14", "type": "cisco_nxos", "protocol": "ssh", "building": "M", "location": "", "name": "DEAD-CORE"}])
    dead = {"10.0.40.13", "10.0.40.14"}
    made = []

    def fake_pdf(html, pdf, **kw):
        made.append(Path(pdf).name)
        Path(pdf).write_bytes(b"%PDF-1.4 made up %%EOF")
        return ""
    real_pdf, real_collect = B.make_pdf, topology.collect_outputs
    logged_into = []

    def fake_collect(address, protocol, login, *a, **kw):
        logged_into.append((address, login.username, login.password))
        return demo_outputs()
    B.make_pdf, topology.collect_outputs = fake_pdf, fake_collect
    try:
        F.forget_login()
        with F.SnmpSwitches(dead=dead) as fake:
            got, _ = _run(client, base, {"scope": ""})
            ok &= check("no SNMP login saved -> refused", got.get("problems") == [webapp.NO_SNMP_LOGIN] and not fake.asked, got)
            F.save_login()
            got, _ = _run(client, base, {"scope": "", "months": "zero"})
            ok &= check("bad months -> refused", "Months" in got["problems"][0], got)
            job, log = _run(client, base, {"scope": ""})
            ok &= check("SNMP only: finished, and never logged in", job["state"] == "done" and not logged_into
                        and fake.logins == [], log)
        run = client.get("/api/topologies/runs", **base).json["runs"][0]
        ok &= check("the set is listed: 2 drawn, 2 not, both PDFs", run["switches"] == 2 and len(run["failed"]) == 2
                    and run["pdfs"] == ["bw", "color"] and made == ["bw.pdf", "color.pdf"], run)
        page = client.get(f"/topology/all/view/{run['run']}/bw", **base).data.decode()
        ok &= check("the Aruba is drawn too, not only Cisco and Dell", "MAS-LIB-1" in page and "Aruba Mobility Access" in page)
        r = client.get(f"/topology/all/download/{run['run']}/color", **base)
        ok &= check("the PDF downloads", r.mimetype == "application/pdf" and r.data.startswith(b"%PDF")
                    and "switch-topologies-" in r.headers["Content-Disposition"], r.headers)
        ok &= check("bad run and style names are 404s", all(client.get(u, **base).status_code == 404 for u in (
            "/topology/all/download/20260101-000000/bw", f"/topology/all/download/{run['run']}/run",
            "/topology/all/view/..%2Fpages/bw", f"/topology/all/view/{run['run']}/..%2Frun")))
        ok &= check("the choice is remembered", webapp.load_settings()["read_with"]["topologies"] == "snmp")

        with F.SnmpSwitches(dead=dead):
            got, _ = _run(client, base, {"scope": "", "read": "cli", "username": "jw"})
            ok &= check("log in picked without a password -> refused", got.get("problems") == ["Enter the password."], got)
            time.sleep(1.1)                                   # a set is named by the second it was made
            job, log = _run(client, base, {"scope": "", "read": "cli", "username": "jw", "password": "pw-typed"})
        ok &= check("a login only to the Catalyst SNMP couldn't read (a Nexus can't be drawn from a login)",
                    logged_into == [("10.0.40.13", "jw", "pw-typed")], logged_into)
        run = client.get("/api/topologies/runs", **base).json["runs"][0]
        ok &= check("it's drawn; only the Nexus is left", run["switches"] == 3 and run["logged_in"] == 1
                    and [f["address"] for f in run["failed"]] == ["10.0.40.14"], run)
        files = [p for p in Path(webapp.DATA_DIR).rglob("*") if p.is_file()]
        ok &= check("the typed password and the SNMP community are saved nowhere", not any(
            s in p.read_bytes() for p in files for s in (b"pw-typed", F.COMMUNITY.encode())))
        ok &= check("no port configs in the set", not any(b"switchport" in p.read_bytes() for p in files if "all" in p.parts))
        ok &= check("Earlier drawings isn't filled with one page per switch", webapp.saved_items("topology") == [])

        B.make_pdf = lambda *a, **kw: "Microsoft Edge or Chrome wasn't found on this PC."
        time.sleep(1.1)
        with F.SnmpSwitches():
            job, log = _run(client, base, {"scope": "s:10.0.40.11"})
        run = client.get("/api/topologies/runs", **base).json["runs"][0]
        ok &= check("no PDF: the set is still saved, to print from the page", job["state"] == "done" and run["pdfs"] == []
                    and "wasn't found" in run["pdf_problem"]
                    and client.get(f"/topology/all/view/{run['run']}/color", **base).status_code == 200, log)
        with F.SnmpSwitches(dead={"10.0.40.11"}):
            before = len(webapp.saved_items("topologies"))
            job, log = _run(client, base, {"scope": "s:10.0.40.11"})
        ok &= check("nothing drawn: nothing saved", job["state"] == "failed" and len(webapp.saved_items("topologies")) == before)
    finally:
        B.make_pdf, topology.collect_outputs = real_pdf, real_collect
    r = client.post("/api/saved/delete-all", json={"kind": "topologies", "confirm": True}, **base)
    ok &= check("sets can be deleted like the other tabs' runs", r.status_code == 200 and not webapp.saved_items("topologies"), r.json)
    return ok


def py39():
    ok = True
    for name in ("topobook.py", "topology.py", "app.py", "../tests/test_topobook.py"):
        try:
            ast.parse((ROOT / "src" / name).read_text(encoding="utf-8"), feature_version=(3, 9))
            good = True
        except SyntaxError as exc:
            good, name = False, f"{name}: {exc}"
        ok &= check(f"{name} parses as Python 3.9", good)
    return ok


def main():
    ok = panels()
    ok &= document()
    ok &= pdfs()
    ok &= web()
    ok &= py39()
    print("\nALL PASSED" if ok else "\nSOME CHECKS FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
