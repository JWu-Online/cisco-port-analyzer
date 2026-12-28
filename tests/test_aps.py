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
sys.path.insert(0, str(ROOT / "src"))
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


# ---- what a Catalyst says when logged into (show commands) ----
CLI_STATUS = """
Port         Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1      AP M101            connected    120        a-full a-1000 10/100/1000BaseTX
Gi1/0/2      AP old             connected    120        a-full  a-100 10/100/1000BaseTX
Gi1/0/3      AP injector        connected    120        a-full a-1000 10/100/1000BaseTX
Gi1/0/4      desk               connected    15         a-full a-1000 10/100/1000BaseTX
Te1/1/1      Uplink to core     connected    trunk        full    10G SFP-10GBase-SR
Po1                             connected    trunk      a-full a-1000
"""
CLI_DESCRIPTIONS = """Interface                      Status         Protocol Description
Gi1/0/1                        up             up       AP M101
Gi1/0/2                        up             up       AP old
Gi1/0/3                        up             up       AP injector
Gi1/0/4                        up             up       desk
Te1/1/1                        up             up       Uplink to core
"""
CLI_LLDP = """Capability codes:
    (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device
    (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other
------------------------------------------------
Local Intf: Gi1/0/1
Chassis id: 204c.0311.0101
Port id: 204c.0311.0101
Port Description: bond0
System Name: M101-AP

System Description:
ArubaOS (MODEL: 515), Version 8.10.0.6

Time remaining: 98 seconds
System Capabilities: B,W
Enabled Capabilities: W
Management Addresses:
    IP: 10.0.120.21
"""
CLI_CDP = """-------------------------
Device ID: M-CORE
Entry address(es):
  IP address: 10.0.0.1
Platform: cisco N9K-C93180YC-EX,  Capabilities: Router Switch IGMP
Interface: TenGigabitEthernet1/1/1,  Port ID (outgoing port): Ethernet1/12
"""
CLI_MACS = """          Mac Address Table
-------------------------------------------
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
 120    204c.0311.0101    DYNAMIC     Gi1/0/1
 120    0024.6c00.0202    DYNAMIC     Gi1/0/2
 120    94b4.0f00.0303    DYNAMIC     Gi1/0/3
  15    0050.5600.0404    DYNAMIC     Gi1/0/4
 120    0024.6c00.0999    DYNAMIC     Te1/1/1
 120    0024.6c00.0888    DYNAMIC     Po1
Total Mac Addresses for this criterion: 6
"""
CLI_POWER = """Module   Available     Used     Remaining
          (Watts)     (Watts)    (Watts)
------   ---------   --------   ---------
1           740.0       45.4       694.6
Interface Admin  Oper       Power   Device              Class Max
                            (Watts)
--------- ------ ---------- ------- ------------------- ----- ----
Gi1/0/1   auto   on         15.4    Ieee PD             4     30.0
Gi1/0/2   auto   on         15.4    Ieee PD             3     30.0
Gi1/0/3   auto   off        0.0     n/a                 n/a   30.0
Gi1/0/4   auto   off        0.0     n/a                 n/a   30.0
"""
CLI_ARP = """Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  10.0.120.32            12   0024.6c00.0202  ARPA   Vlan120
"""
CLI_OUTPUTS = {"prompt": "M1-IDF", "status": CLI_STATUS, "descriptions": CLI_DESCRIPTIONS, "lldp": CLI_LLDP,
               "cdp": CLI_CDP, "macs": CLI_MACS, "power": CLI_POWER, "arp": CLI_ARP, "location": "M bldg 1st floor"}


def logging_in():
    ok = True
    print("\nLogging in (only where SNMP couldn't read)")
    ok &= check("speeds from the status table", [A.speed_mbps(t) for t in ("a-1000", "1000", "a-100", "10G", "auto", "--", "")]
                == [1000, 1000, 100, 10000, None, None, None])
    ok &= check("ARP: MAC -> IP", A.arp_from(CLI_ARP) == {"0024.6c00.0202": "10.0.120.32"})
    switch = {"address": "10.0.40.11", "type": "cisco_ios", "protocol": "telnet", "building": "M", "location": "",
              "name": ""}
    read = A.read_from_outputs(switch, CLI_OUTPUTS)
    ok &= check("ports: status words, speed, PoE state and class", read["ports"]["Gi1/0/1"]["status"] == "connected"
                and read["ports"]["Gi1/0/1"]["speed"] == 1000 and read["ports"]["Gi1/0/1"]["poe"] == "delivering"
                and read["ports"]["Gi1/0/1"]["poe_class"] == "class4" and read["ports"]["Gi1/0/3"]["poe"] == "searching"
                and read["ports"]["Gi1/0/2"]["speed"] == 100, read["ports"].get("Gi1/0/1"))
    ok &= check("the switch's name from its prompt, its location, read by Login",
                read["name"] == "M1-IDF" and read["location"] == "M bldg 1st floor" and read["read_by"] == "Login"
                and not read["problem"])
    found, _learned, _notes = A.find([read], [switch], A.DEFAULT_PREFIXES)
    by = {a["port"]: a for a in found}
    ok &= check("the AP that announced itself, the two found by MAC; not the uplink, the port-channel or the desk",
                sorted(by) == ["Gi1/0/1", "Gi1/0/2", "Gi1/0/3"], sorted(by))
    a = by.get("Gi1/0/1", {})
    ok &= check("announced: name, model, IP, PoE+, status, read by Login",
                (a.get("name"), a.get("model"), a.get("ip"), a.get("poe_class"), a.get("status"), a.get("read_by"))
                == ("M101-AP", "AP-515", "10.0.120.21", "4 (PoE+, up to 30 W)", "connected", "Login"), a)
    ok &= check("found by MAC: IP from the switch's ARP, slow port and no power flagged",
                by["Gi1/0/2"]["ip"] == "10.0.120.32" and "100 Mb" in by["Gi1/0/2"]["check"]
                and "power injector" in by["Gi1/0/3"]["check"], (by["Gi1/0/2"], by["Gi1/0/3"]["check"]))
    ok &= check("SNMP couldn't read: no answer, or no MAC table at all; a full read doesn't need a login",
                A.needs_login({"problem": "No answer", "macs": [], "macs_ok": False})
                and A.needs_login({"problem": "", "macs": [], "macs_ok": False})
                and not A.needs_login({"problem": "", "macs": [{"mac": "x"}], "macs_ok": False})
                and not A.needs_login({"problem": "", "macs": [], "macs_ok": True}))
    real = A.collect_cli

    def refused(*a, **k):
        raise OSError("Authentication failed.")
    A.collect_cli = refused
    try:
        bad = A.read_cli(switch, None)
    finally:
        A.collect_cli = real
    ok &= check("a login that fails comes back as that switch's problem", bad["problem"] and bad["read_by"] == "Login", bad)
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
        r = client.post("/api/aps/run", json={"scope": ""}, **base)
        ok &= check("the run starts (SNMP only when nothing else is picked)", r.status_code == 200, r.json)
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
    ok &= check("SNMP only: the choice is remembered", webapp.load_settings()["read_with"]["aps"] == "snmp")

    # "SNMP, then log in where SNMP can't": a login only to the switch that didn't answer SNMP
    logged_into = []

    def fake_collect(switch, login, timeout=20):
        logged_into.append((switch["address"], login.username, login.password))
        if switch["type"] != "cisco_ios":
            raise OSError("Authentication failed.")
        return CLI_OUTPUTS
    real_collect = A.collect_cli
    A.collect_cli = fake_collect
    try:
        with F.SnmpSwitches(dead={"10.0.40.13"}) as fake:
            r = client.post("/api/aps/run", json={"scope": "", "read": "cli", "username": "jw"}, **base)
            ok &= check("log in picked without a password -> refused", r.status_code == 400
                        and r.json["problems"] == ["Enter the password."], r.json)
            r = client.post("/api/aps/run", json={"scope": "", "read": "cli", "username": "jw", "password": "pw-typed"},
                            **base)
            ok &= check("the run starts", r.status_code == 200, r.json)
            started = time.time()
            while client.get("/api/aps/job", **base).json["state"] == "running" and time.time() - started < 120:
                time.sleep(0.2)
            job = client.get("/api/aps/job", **base).json
            log = [ln["msg"] for ln in job["lines"]]
            for m in log:
                print("    " + m)
            ok &= check("SNMP first, then a login only to the switches SNMP couldn't read (no answer; no MAC table)",
                        job["state"] == "done" and sorted(a for a, _u, _p in logged_into) == ["10.0.40.12", "10.0.40.13"]
                        and logged_into[0][1:] == ("jw", "pw-typed")
                        and sorted(a for a, _c, _s in fake.asked) == ["10.0.40.11", "10.0.40.12", "10.0.40.13"], logged_into)
            ok &= check("the log says so", log[0].startswith("Reading over SNMP first; logging in only")
                        and any(m.startswith("Logging in to 2 switches SNMP couldn't read") for m in log)
                        and any("MAS-LIB-1" in m and "logging in didn't work either: login failed" in m
                                for m in log), log)
    finally:
        A.collect_cli = real_collect
    run = client.get("/api/aps/runs", **base).json["runs"][0]
    ok &= check("nothing failed: the dead switch was read by logging in", run["failed"] == [] and run["switches"] == 3, run)
    rows = list(csv.DictReader(io.StringIO(client.get(f"/aps/download/{run['run']}", **base).data.decode("utf-8-sig"))))
    ok &= check("its APs are in the CSV, Read by Login",
                any(row["Switch"] == "M1-IDF" and row["Read by"] == "Login" and row["AP name"] == "M101-AP" for row in rows)
                and any(row["Read by"] == "SNMP" for row in rows), [(r_["Switch"], r_["Read by"]) for r_ in rows])
    ok &= check("the choice is remembered", webapp.load_settings()["read_with"]["aps"] == "cli")
    ok &= check("the typed password is saved nowhere", not any(b"pw-typed" in p.read_bytes()
                                                               for p in Path(webapp.DATA_DIR).rglob("*") if p.is_file()))
    for name in [p.name for p in webapp.saved_items("aps")]:
        r = client.post("/api/saved/delete", json={"kind": "aps", "name": name}, **base)
    ok &= check("runs can be deleted like the other tabs'", r.status_code == 200 and not webapp.saved_items("aps"), r.json)
    return ok


def py39():
    ok = True
    for name in ("aps.py", "snmpread.py", "lldp.py", "app.py", "../tests/test_aps.py"):
        src = (ROOT / "src" / name).read_text(encoding="utf-8")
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
    ok &= logging_in()
    ok &= web()
    ok &= py39()
    print("\nALL PASSED" if ok else "\nSOME CHECKS FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
