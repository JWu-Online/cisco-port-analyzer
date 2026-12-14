"""
Access points test: MAC prefixes, finding APs (announced, and by MAC maker past the uplinks), the port checks,
the PoE class over SNMP, and a full run through the web app over made-up SNMP tables (never a login).

    python tests/test_aps.py
"""

import ast
import csv
import io
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("PA_DATA_DIR", tempfile.mkdtemp(prefix="pa-aps-test-"))

import aps as A  # noqa: E402
import snmpread  # noqa: E402
import snmp_fakes as F  # noqa: E402
import app as webapp  # noqa: E402

F.install_keyring()          # a pretend Credential Manager: the real one is never read or written


def check(label, condition, detail=""):
    print(("  PASS  " if condition else "  FAIL  ") + label + (f"   ({detail})" if detail and not condition else ""))
    return bool(condition)


def port(speed=1000, poe="delivering", poe_class="class4", vlan="120", description="", oper="up"):
    return {"oper": oper, "admin": "up", "speed": speed, "poe": poe, "poe_class": poe_class, "vlan": vlan,
            "description": description}


def heard(local, kind, name="", mac="", ip="", platform="", source="LLDP"):
    return {"local": local, "source": source, "name": name, "chassis": mac, "port": "", "ip": ip,
            "caps": "W" if kind == "ap" else "B, R", "platform": platform, "model": "", "kind": kind}


def a_switch(address, name, ports, neighbors=(), macs=(), arp=None, building="B", problem="", lldp_ok=True):
    return {"address": address, "name": name, "type": "cisco_ios", "building": building, "location": "",
            "snmp_location": "", "hostname": name, "problem": problem, "ports": ports, "neighbors": list(neighbors),
            "macs": [{"mac": m, "vlan": 120, "port": p} for m, p in macs], "arp": arp or {}, "lldp_ok": lldp_ok,
            "macs_ok": True, "mac_problem": ""}


def prefixes():
    ok = True
    print("\nMAC prefixes")
    ok &= check("prefix_of: colons, dashes, dots, bare, a whole MAC",
                [A.prefix_of(t) for t in ("00:0B:86", "00-0b-86", "000b.86", "000B86", "000b.8611.2233", "xyz", "000b8")]
                == ["000b86"] * 5 + ["", ""])
    good, bad = A.parse_prefixes("00:0B:86\n20-4c-03, 94b40f\n\n# a comment\n000b86\nnot one\n000b.8611.2233")
    ok &= check("parse_prefixes: one per line or by commas, no repeats, comments skipped, bad ones named",
                good == ["000b86", "204c03", "94b40f"] and bad == ["not one", "000b.8611.2233"], (good, bad))
    ok &= check("shown as 00:0B:86", A.shown_prefix("000b86") == "00:0B:86")
    ok &= check("no saved list -> the default list", A.prefixes_from({"ap_prefixes": None}) == A.DEFAULT_PREFIXES
                and A.prefixes_from({}) == A.DEFAULT_PREFIXES)
    ok &= check("a saved list is used as it is", A.prefixes_from({"ap_prefixes": ["94:B4:0F", "000b86"]})
                == ["000b86", "94b40f"])
    ok &= check("the default list is all six hex digits, no repeats",
                all(len(p) == 6 and A.prefix_of(p) == p for p in A.DEFAULT_PREFIXES)
                and len(set(A.DEFAULT_PREFIXES)) == len(A.DEFAULT_PREFIXES))
    return ok


def words():
    ok = True
    print("\nWords")
    ok &= check("Aruba's 'MODEL: 515' is an AP-515", A.model_of("", "ArubaOS (MODEL: 515), Version 8.10.0.6") == "AP-515")
    ok &= check("a model that isn't a number stays as it is", A.model_of("", "ArubaOS (MODEL: IAP-305), Version 8") == "IAP-305")
    ok &= check("no MODEL: the model it gave", A.model_of("C9120AXI-B", "Cisco AP Software") == "C9120AXI-B")
    ok &= check("speeds", [A.speed_text(s) for s in (None, 100, 1000, 2500, 10000)] == ["", "100 Mb", "1 Gb", "2.5 Gb", "10 Gb"])
    ok &= check("a 100 Mb port is flagged", A.checks_for(port(speed=100)) == ["Port runs at 100 Mb (new APs want 1 Gb or faster)"])
    ok &= check("a port the switch doesn't power is flagged",
                A.checks_for(port(poe="searching")) == ["The switch isn't powering it (nothing is drawing power): "
                                                        "a power injector?"])
    ok &= check("a 1 Gb powered port, or one with no PoE table, has nothing to check",
                A.checks_for(port()) == [] and A.checks_for(port(poe="")) == [])
    import lldp
    ok &= check("an Aruba AP's 'ArubaOS (MODEL: 515)' is an access point; an Aruba switch's isn't",
                lldp.kind_of({"source": "LLDP", "platform": "ArubaOS (MODEL: 515), Version 8.10", "caps": ""}) == "ap"
                and lldp.kind_of({"source": "LLDP", "platform": "ArubaOS (MODEL: Aruba S2500-48P), Version 7.4",
                                  "caps": "B"}) == "network")
    return ok


def finding():
    ok = True
    print("\nFinding access points")
    ap_mac = "204c.0311.0001"            # an Aruba prefix in the default list
    learn_mac = "a1b2.c300.0001"         # a prefix in no list: learned from the AP that announced itself
    core = heard("Te1/1/1", "network", name="M-CORE", ip="10.0.0.1", source="CDP")
    s1 = a_switch("10.0.40.11", "M1-IDF", {
        "Gi1/0/1": port(description="AP M101"), "Gi1/0/2": port(speed=100), "Gi1/0/3": port(poe="searching"),
        "Gi1/0/4": port(), "Gi1/0/5": port(), "Gi1/0/6": port(), "Gi1/0/9": port(), "Gi1/0/10": port(),
        "Te1/1/1": port(speed=10000, poe="", vlan="trunk")},
        neighbors=[heard("Gi1/0/1", "ap", name="M101-AP", mac=ap_mac, ip="10.0.120.21",
                         platform="ArubaOS (MODEL: 515), Version 8.10"),
                   heard("Gi1/0/9", "ap", name="M109-AP", mac=learn_mac, platform="ArubaOS (MODEL: 635)"), core],
        macs=[(ap_mac, "Gi1/0/1"),                                 # the announced AP's own MAC: not twice
              ("0024.6c00.0002", "Gi1/0/2"),                       # an Aruba MAC alone on a port: found by MAC
              ("94b4.0f00.0003", "Gi1/0/3"),
              ("a1b2.c300.0004", "Gi1/0/4"),                       # the learned prefix
              ("0050.5600.0005", "Gi1/0/5"),                       # not an AP maker's
              ("0024.6c00.0099", "Te1/1/1"),                       # behind the core: passing through
              ("0024.6c00.0002", "Te1/1/1")]
        + [(f"0050.56aa.{i:04x}", "Gi1/0/6") for i in range(45)] + [("000b.8600.0006", "Gi1/0/6")],  # a busy port
        arp={"0024.6c00.0002": "10.0.120.30"})
    # The same AP-maker MAC on two switches: the port with fewer MAC addresses is where it's plugged in; a port
    # leading to a switch on the list is passing
    s2 = a_switch("10.0.40.12", "M2-IDF", {"Gi1/0/7": port(), "Gi1/0/8": port(), "Gi1/0/48": port()},
                  neighbors=[heard("Gi1/0/48", "other", name="M1-IDF")],
                  macs=[("94b4.0f00.0007", "Gi1/0/7"), ("0050.56bb.0001", "Gi1/0/7"),
                        ("94b4.0f00.0007", "Gi1/0/8"), ("0024.6c00.0002", "Gi1/0/48")])
    dead = a_switch("10.0.40.13", "M3-IDF", {}, problem="No answer from 10.0.40.13 over SNMP.")
    quiet = a_switch("10.0.40.14", "M4-IDF", {"Gi1/0/1": port()}, macs=[("0024.6c00.0014", "Gi1/0/1")],
                     lldp_ok=False)
    listed = [{"address": r["address"], "name": r["name"]} for r in (s1, s2, dead, quiet)]
    found, learned, notes = A.find([s1, s2, dead, quiet], listed, A.DEFAULT_PREFIXES, busy=40)
    by = {(a["switch"], a["port"]): a for a in found}
    ok &= check("every AP found once, and nothing else",
                sorted(by) == [("M1-IDF", "Gi1/0/1"), ("M1-IDF", "Gi1/0/2"), ("M1-IDF", "Gi1/0/3"), ("M1-IDF", "Gi1/0/4"),
                               ("M1-IDF", "Gi1/0/9"), ("M2-IDF", "Gi1/0/8"), ("M4-IDF", "Gi1/0/1")] and len(found) == 7,
                sorted(by))
    a = by[("M1-IDF", "Gi1/0/1")]
    ok &= check("an announced AP: name, model, MAC, IP, port description, speed, PoE and class",
                (a["how"], a["found_by"], a["name"], a["model"], a["mac"], a["ip"], a["description"], a["speed"],
                 a["poe"], a["poe_class"]) == ("announced", "Announced itself (LLDP)", "M101-AP", "AP-515", ap_mac,
                                               "10.0.120.21", "AP M101", "1 Gb", "On", "4 (PoE+, up to 30 W)"), a)
    b = by[("M1-IDF", "Gi1/0/2")]
    ok &= check("found by MAC maker: the prefix it matched, its IP from ARP, the 100 Mb port to check",
                b["how"] == "mac" and b["found_by"] == "MAC maker (00:24:6C)" and b["ip"] == "10.0.120.30"
                and b["macs_on_port"] == 1 and "100 Mb" in b["check"], b)
    ok &= check("not on the uplink to the core, nor on the port to another listed switch",
                not any(a["port"] in ("Te1/1/1", "Gi1/0/48") for a in found))
    ok &= check("no PoE from the switch is flagged", "power injector" in by[("M1-IDF", "Gi1/0/3")]["check"])
    ok &= check("a prefix learned from an AP that announced itself finds a silent one",
                learned == ["a1b2c3"] and by[("M1-IDF", "Gi1/0/4")]["found_by"] == "MAC maker (A1:B2:C3)", learned)
    ok &= check("the same MAC on two switches: the port with fewer MAC addresses wins",
                ("M2-IDF", "Gi1/0/7") not in by and by[("M2-IDF", "Gi1/0/8")]["mac"] == "94b4.0f00.0007")
    ok &= check("a busy port (more than the busy limit) isn't counted, and the page says so",
                ("M1-IDF", "Gi1/0/6") not in by and any("busy ports" in n for n in notes), notes)
    ok &= check("a switch where LLDP heard nothing gets a note that names lldp run",
                any("M4-IDF" in n and "lldp run" in n for n in notes), notes)
    ok &= check("the switch that couldn't be read adds nothing", not any(a["switch"] == "M3-IDF" for a in found))
    s = A.summary(found)
    ok &= check("summary: total, announced, by MAC, to check, by building and model",
                (s["total"], s["announced"], s["by_mac"], s["to_check"]) == (7, 2, 5, 2)
                and s["by_building"] == [("B", 7)] and s["by_model"][0] == ("Unknown (found by MAC)", 5), s)
    data = A.page_data([s1, s2, dead, quiet], listed, A.DEFAULT_PREFIXES, 40, "test")
    ok &= check("page data: failed switches and learned prefixes", data["failed"][0]["address"] == "10.0.40.13"
                and data["learned"] == ["A1:B2:C3"] and data["read"] == 3, data["failed"])
    text = A.csv_text(found)
    rows = list(csv.reader(io.StringIO(text)))
    ok &= check("CSV: the header and a row per AP", rows[0] == [c[0] for c in A.COLUMNS] and len(rows) == 8)
    evil = A.csv_text([{**found[0], "description": "=HYPERLINK(\"x\")"}])
    ok &= check("CSV cells that look like formulas are escaped", "'=HYPERLINK" in evil, evil)
    return ok


def poe_class():
    ok = True
    print("\nPoE class over SNMP")
    tables = {snmpread.PETH_STATUS: [((1, 1), 3), ((1, 2), 2)], snmpread.PETH_CLASS: [((1, 1), 5), ((1, 2), 1)]}
    facts = {"poe_budget": {}}
    ports = {"Gi1/0/1": {"poe": "", "poe_class": ""}, "Gi1/0/2": {"poe": "", "poe_class": ""}}
    snmpread._read_poe(lambda oid, vlan=None: tables.get(oid, []), facts, ports)
    ok &= check("class4 for the powered port, class0 for the other", ports["Gi1/0/1"]["poe_class"] == "class4"
                and ports["Gi1/0/2"]["poe_class"] == "class0" and ports["Gi1/0/1"]["poe"] == "delivering", ports)
    asked = []
    snmpread._read_poe(lambda oid, vlan=None: asked.append(oid) or [], facts, {"Gi1/0/1": {"poe": "", "poe_class": ""}})
    ok &= check("no PoE table: the class table isn't asked for", snmpread.PETH_CLASS not in asked, asked)
    return ok


def web():
    ok = True
    print("\nThe web page")
    client = webapp.app.test_client()
    base = {"base_url": f"http://127.0.0.1:{webapp.PORT}"}
    ok &= check("the tab and the made-up building open",
                client.get("/aps", **base).status_code == 200 and b"M101-AP" in client.get("/aps/demo", **base).data)
    ok &= check("the main page links to it", b'href="/aps"' in client.get("/", **base).data)
    ok &= check("another host is refused", client.get("/aps", base_url="http://evil.example:5000").status_code == 403)
    ok &= check("a POST that isn't JSON is refused", client.post("/api/aps/run", data="scope=", **base).status_code == 415)

    r = client.get("/api/aps/prefixes", **base).json
    ok &= check("prefixes start as the default list", not r["custom"] and r["prefixes"] == r["default"]
                and "00:0B:86" in r["prefixes"])
    r = client.post("/api/aps/prefixes", json={"text": "00:0B:86\nzz:zz"}, **base)
    ok &= check("a bad prefix is refused and named", r.status_code == 400 and "zz:zz" in r.json["problems"][0])
    r = client.post("/api/aps/prefixes", json={"text": "00:0B:86\n94-B4-0F"}, **base)
    ok &= check("a list is saved", r.status_code == 200 and r.json["custom"] and r.json["prefixes"] == ["00:0B:86", "94:B4:0F"]
                and webapp.load_settings()["ap_prefixes"] == ["000b86", "94b40f"])
    r = client.post("/api/aps/prefixes", json={"reset": True}, **base)
    ok &= check("back to the default list", r.status_code == 200 and not r.json["custom"]
                and webapp.load_settings()["ap_prefixes"] is None)

    switch_list = [{"address": "10.0.40.11", "type": "cisco_ios", "protocol": "telnet", "building": "C",
                    "location": "", "name": "C449"},
                   {"address": "10.0.40.12", "type": "aruba_mas", "protocol": "telnet", "building": "M",
                    "location": "", "name": ""},
                   {"address": "10.0.40.13", "type": "cisco_ios", "protocol": "telnet", "building": "M",
                    "location": "", "name": "DEAD"}]
    webapp.save_switches(switch_list)
    F.forget_login()
    with F.SnmpSwitches(dead={"10.0.40.13"}) as fake:
        r = client.post("/api/aps/run", json={"scope": ""}, **base)
        ok &= check("no SNMP login saved -> refused with the Device tracker sentence",
                    r.status_code == 400 and r.json["problems"] == [webapp.NO_SNMP_LOGIN] and not fake.asked, r.json)
        F.save_login()
        r = client.post("/api/aps/run", json={"scope": "", "read": "cli", "password": "x"}, **base)
        ok &= check("the run starts (and asking to log in changes nothing)", r.status_code == 200, r.json)
        started = time.time()
        while client.get("/api/aps/job", **base).json["state"] == "running" and time.time() - started < 120:
            time.sleep(0.2)
        job = client.get("/api/aps/job", **base).json
        log = [ln["msg"] for ln in job["lines"]]
        for m in log:
            print("    " + m)
        ok &= check("finished; the first line says SNMP", job["state"] == "done" and log[0] == "Reading over SNMP (no logins).", log)
        ok &= check("no telnet/SSH session was opened", fake.logins == [], fake.logins)
        ok &= check("the switch that doesn't answer is reported", any("Couldn't read" in m and "10.0.40.13" in m for m in log))
    runs = client.get("/api/aps/runs", **base).json
    run = runs["runs"][0]
    ok &= check("the run is listed", runs["total"] == 1 and run["run"] == job["report_file"] and run["switches"] == 2
                and len(run["failed"]) == 1, run)
    ok &= check("its page opens", client.get(f"/aps/view/{run['run']}", **base).status_code == 200)
    r = client.get(f"/aps/download/{run['run']}", **base)
    rows = list(csv.DictReader(io.StringIO(r.data.decode("utf-8-sig"))))
    ok &= check("CSV: UTF-8 with a BOM, the columns, and the Catalyst's AP that announced itself",
                r.data.startswith(b"\xef\xbb\xbf") and list(rows[0]) == [c[0] for c in A.COLUMNS]
                and any(row["Found by"].startswith("Announced itself") for row in rows), rows[:2])
    ok &= check("a bad run name is a 404", client.get("/aps/view/..%2Fx", **base).status_code == 404
                and client.get("/aps/download/20260101-000000", **base).status_code == 404)
    ok &= check("no SNMP community saved anywhere", not any(F.COMMUNITY.encode() in p.read_bytes()
                                                            for p in Path(webapp.DATA_DIR).rglob("*") if p.is_file()))
    r = client.post("/api/saved/delete", json={"kind": "aps", "name": run["run"]}, **base)
    ok &= check("a run can be deleted like the other tabs'", r.status_code == 200 and not webapp.saved_items("aps"), r.json)
    return ok


def py39():
    ok = True
    for name in ("aps.py", "snmpread.py", "lldp.py", "app.py", "tests/test_aps.py"):
        src = (ROOT / name).read_text(encoding="utf-8")
        try:
            ast.parse(src, feature_version=(3, 9))
            good = True
        except SyntaxError:
            good = False
        ok &= check(f"{name} parses as Python 3.9", good)
    return ok


def main():
    ok = prefixes()
    ok &= words()
    ok &= finding()
    ok &= poe_class()
    ok &= web()
    ok &= py39()
    print("\nALL PASSED" if ok else "\nSOME CHECKS FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
