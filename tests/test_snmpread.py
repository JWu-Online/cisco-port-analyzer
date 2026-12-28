"""
The shared SNMP reader: made-up switches in, plain facts out.

    python tests/test_snmpread.py

No switch is asked anything: the switches are made-up SNMP tables (tests/snmp_samples.py).
"""

import json
import os
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))
os.environ["PA_DATA_DIR"] = tempfile.mkdtemp(prefix="pa-snmpread-test-")

import analyzer  # noqa: E402
import lldp  # noqa: E402
import network  # noqa: E402
import portdocs  # noqa: E402
import snmp_samples as S  # noqa: E402
import switches  # noqa: E402
import snmpread  # noqa: E402
import snmpwalk  # noqa: E402
import tracker as T  # noqa: E402
from server import collect  # noqa: E402

ok = True


def check(label, condition, detail=""):
    global ok
    print(("  PASS  " if condition else "  FAIL  ") + label + (f"   ({detail})" if detail and not condition else ""))
    ok &= bool(condition)


CISCO = {"address": "10.0.1.11", "type": "cisco_ios", "name": ""}
DELL = {"address": "10.0.2.12", "type": "dell_powerconnect", "name": "B2-IDF"}
NEXUS = {"address": "10.0.0.1", "type": "cisco_nxos", "name": "CORE-1"}
ARUBA = {"address": "10.0.3.13", "type": "aruba_mas", "name": ""}


def test_catalyst_stack():
    print("Catalyst stack")
    sw = S.catalyst_stack()
    f = snmpread.read_facts(S.walker(sw), CISCO)
    p = f["ports"]
    check("name is the short sysName", f["name"] == "C449_2960S", f["name"])
    check("two members, master and member", [(m["number"], m["role"]) for m in f["members"]]
          == [(1, "master"), (2, "member")], f["members"])
    check("member model and state", f["members"][0]["model"] == "WS-C2960S-48FPS-L" and f["members"][1]["state"] == "ready")
    check("stack ports go to their member", [len(m["stack_ports"]) for m in f["members"]] == [2, 2]
          and f["members"][0]["stack_ports"][0] == {"status": "up", "neighbor": "StackSub-St2-2"}, f["members"])
    check("two chassis rows, the module is left out", [h["serial"] for h in f["hardware"]]
          == ["FOC1111A1AA", "FOC2222B2BB"], f["hardware"])
    check("access VLAN", p["Gi1/0/1"]["vlan"] == "10")
    check("voice VLAN", p["Gi1/0/1"]["voice_vlan"] == "40" and p["Gi1/0/2"]["voice_vlan"] == "")
    check("trunk", p["Gi1/1/1"]["vlan"] == "trunk")
    check("duplex", p["Gi1/0/1"]["duplex"] == "Full" and p["Gi1/0/2"]["duplex"] == "Half"
          and p["Gi1/0/3"]["duplex"] == "")
    check("PoE by member and port", p["Gi1/0/1"]["poe"] == "delivering" and p["Gi1/0/2"]["poe"] == "searching"
          and p["Gi2/0/1"]["poe"] == "fault" and p["Gi1/1/1"]["poe"] == "", [x["poe"] for x in p.values()])
    check("PoE budget", f["poe_budget"] == {1: {"total_w": 370, "used_w": 60}, 2: {"total_w": 370, "used_w": 0}},
          f["poe_budget"])
    check("VLAN names", f["vlan_names"]["10"] == "Data")
    check("location", f["location"] == "C449 closet")
    check("uptime from the engine time, ticks kept", f["uptime_s"] == 8639000 and f["uptime_ticks"] == 863900000)
    check("config changed seconds ago", f["config_changed_s"] == 6400, f["config_changed_s"])
    check("chassis MAC", f["chassis_mac"] == "0011.2233.9999", f["chassis_mac"])
    check("port state, speed, counters", p["Gi1/0/1"]["admin"] == "up" and p["Gi1/0/4"]["oper"] == "down"
          and p["Gi1/0/1"]["speed"] == 1000 and p["Gi1/0/1"]["in_octets"] == 5001 and p["Gi1/0/1"]["in_err"] == 0)
    check("ifLastChange", p["Gi1/0/4"]["last_change"] == 863260000 and p["Gi2/0/1"]["last_change"] == 0)
    check("description is the alias", p["Gi1/0/1"]["description"] == "C449-12 phone")
    check("neighbors are the tracker's", f["neighbors"] == T.read_switch(S.walker(sw), CISCO)["neighbors"]
          and len(f["neighbors"]) == 4)
    check("macs and arp copied", f["macs"] and f["arp"])
    check("front-panel ports only", "Vl10" not in p and not [n for n in p if n.lower().startswith(("stack", "vl"))],
          sorted(p))
    check("nothing missing, no problem", f["missing"] == [] and f["problem"] == "", f["missing"])
    check("the facts are plain JSON", json.loads(json.dumps(f, default=str)) is not None)


def test_dell():
    print("Dell")
    f = snmpread.read_facts(S.walker(S.dell()), DELL)
    p = f["ports"]
    check("VLAN from the Q-BRIDGE PVID", p["Gi1/0/1"]["vlan"] == "20" and p["Te1/0/1"]["vlan"] == "20", p)
    check("a tagged port is a trunk with its VLANs", p["Gi1/0/3"]["vlan"] == "trunk"
          and p["Gi1/0/3"]["tagged"] == ["20", "30"], p["Gi1/0/3"])
    check("VLAN names from Q-BRIDGE", f["vlan_names"] == {"20": "Phones", "30": "Cameras"}, f["vlan_names"])
    check("HC octets kept for the Dell rule", p["Gi1/0/3"]["in_octets"] == 0 and p["Gi1/0/1"]["in_octets"] == 123456)
    check("no engine time: uptime from sysUpTime", f["uptime_s"] == 40000 and f["uptime_ticks"] == 4000000)
    check("no entity MIB: a hardware note, no members", f["members"] == []
          and any(m["table"] == "hardware" and "Hardware" in m["text"] for m in f["missing"]), f["missing"])


def test_review_fixes():
    print("Review fixes")
    f = snmpread.read_facts(S.walker(S.catalyst_standalone()), CISCO)
    p = f["ports"]
    check("standalone Catalyst: Fa0/n is PoE group 1", p["Fa0/1"]["poe"] == "delivering"
          and p["Fa0/2"]["poe"] == "searching", [x["poe"] for x in p.values()])
    check("standalone Catalyst: an uplink gets no PoE", p["Gi0/1"]["poe"] == "", p["Gi0/1"])
    d = snmpread.read_facts(S.walker(S.dell()), DELL)["ports"]
    check("Dell: Gi1/0/1 has PoE, Te1/0/1 does not take it", d["Gi1/0/1"]["poe"] == "delivering"
          and d["Te1/0/1"]["poe"] == "", (d["Gi1/0/1"]["poe"], d["Te1/0/1"]["poe"]))

    nx = S.nexus()
    for k in [k for k in nx[None] if k.startswith(snmpread.QBRIDGE_UNTAGGED)]:
        del nx[None][k]
    f = snmpread.read_facts(S.walker(nx), NEXUS)
    p = f["ports"]
    check("no untagged table: PVID used, nothing is a trunk", p["Eth1/1"]["vlan"] == "10" and p["Eth1/2"]["vlan"] == "10"
          and p["Eth1/1"]["tagged"] == [] and p["Eth1/2"]["tagged"] == [], p)
    check("no untagged table: a note says so", any("untagged" in m["text"] and m["table"] == "vlans" for m in f["missing"]), f["missing"])

    sw = S.catalyst_stack()
    sw[None][f"{T.IF_NAME}.8"] = b"Gi2/0/2"              # no vmVlan, no trunk status
    f = snmpread.read_facts(S.walker(sw), CISCO)
    check("Cisco port with no VLAN and no trunk: vlan is empty, not routed", f["ports"]["Gi2/0/2"]["vlan"] == "", f["ports"]["Gi2/0/2"])
    check("... and a note says so", any("neither" in m["text"] and m["table"] == "vlans" for m in f["missing"]), f["missing"])

    def failing(*prefixes):
        inner = S.walker(S.catalyst_stack())

        def walk(oid, vlan=None):
            if any(oid.startswith(x) for x in prefixes):
                raise snmpwalk.SnmpError("Timed out.")
            return inner(oid, vlan)
        return walk
    add_ons = (snmpread.ENT_PHYSICAL, snmpread.CSW_SWITCH, snmpread.CSW_STACK_PORT, snmpread.PETH_STATUS,
               snmpread.PETH_MAIN_POWER, snmpread.DOT3_DUPLEX, snmpread.CCM_RUNNING_CHANGED, snmpread.SNMP_ENGINE_TIME,
               snmpread.LLDP_LOC_CHASSIS_ID, snmpread.VTP_VLAN_NAME, snmpread.VLAN_TRUNK_STATUS)
    f = snmpread.read_facts(failing(*add_ons), CISCO)
    check("add-on walks failing: the switch is kept", f["problem"] == "" and "Gi1/0/1" in f["ports"]
          and f["ports"]["Gi1/0/1"]["admin"] == "up", f["problem"])
    check("add-on walks failing: each table is named", all(any(w in m["text"] for m in f["missing"]) for w in
          ("entity", "StackWise", "PoE", "EtherLike", "CONFIG-MAN", "Engine time", "Chassis ID", "VTP", "Trunk")), f["missing"])
    check("add-on walks failing: uptime falls back to sysUpTime", f["uptime_s"] == 8639000)
    broke = False
    try:
        snmpread.read_facts(failing(snmpread.SYS_UPTIME), CISCO)
    except snmpwalk.SnmpError:
        broke = True
    check("a core walk failing still fails the switch", broke)


def test_nexus():
    print("Nexus")
    f = snmpread.read_facts(S.walker(S.nexus()), NEXUS)
    p = f["ports"]
    check("only front-panel ports", sorted(p) == ["Eth1/1", "Eth1/2"], sorted(p))
    check("untagged and tagged VLANs", p["Eth1/1"]["vlan"] == "10" and p["Eth1/2"]["vlan"] == "trunk"
          and p["Eth1/2"]["tagged"] == ["10", "20"], p)
    check("a hardware row makes one member", len(f["members"]) == 1 and f["members"][0]["model"] == "N7K-C7010")
    check("uptime from sysUpTime", f["uptime_s"] == 1234567)


def test_aruba():
    print("Aruba")
    f = snmpread.read_facts(S.walker(S.aruba()), ARUBA)
    check("VLAN from Q-BRIDGE", f["ports"]["GE0/0/1"]["vlan"] == "30" and "vlan 1" not in f["ports"], f["ports"])
    f = snmpread.read_facts(S.walker(S.aruba(vlans=False)), ARUBA)
    check("no VLAN MIB: ports still listed", sorted(f["ports"]) == ["GE0/0/1", "GE0/0/2", "GE0/0/48"], sorted(f["ports"]))
    check("no VLAN MIB: VLAN is empty", all(p["vlan"] == "" for p in f["ports"].values()))
    check("no VLAN MIB: a note says so", any("VLAN" in m["text"] and m["table"] == "vlans" for m in f["missing"]), f["missing"])
    check("no VLAN MIB: no problem", f["problem"] == "")


class _Dead:
    def __init__(self, *a, **k):
        _Dead.args = (a, k)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def walk(self, oid, vlan=None):
        raise snmpwalk.SnmpError("No answer from the switch.")


class _Boom(_Dead):
    def walk(self, oid, vlan=None):
        raise ValueError("bad value")


def test_read():
    print("read(): never raises")
    real = snmpwalk.Session
    try:
        snmpwalk.Session = _Dead
        os.environ["PA_SNMP_PORT"] = "1161"
        f = snmpread.read(CISCO, {"version": "2c", "community": "x"}, {"timeout": 2, "retries": 0})
        check("an SNMP failure is the problem", f["problem"] == "No answer from the switch." and f["ports"] == {}, f["problem"])
        check("the settings and the test port reach the session", _Dead.args[1]["timeout"] == 2.0
              and _Dead.args[1]["retries"] == 0 and _Dead.args[1]["port"] == 1161, _Dead.args)
        check("the failure still names the switch", f["address"] == "10.0.1.11" and f["type"] == "cisco_ios")
        snmpwalk.Session = _Boom
        f = snmpread.read(CISCO, {}, {})
        check("any other error is a problem too", "ValueError" in f["problem"] and f["ports"] == {}, f["problem"])
        check("defaults: timeout 3, retries 1", _Dead.args[1]["timeout"] == 3.0 and _Dead.args[1]["retries"] == 1)
    finally:
        snmpwalk.Session = real
        os.environ.pop("PA_SNMP_PORT", None)


def test_misc():
    print("Debug file and the status constants")
    f = snmpread.read_facts(S.walker(S.catalyst_stack()), CISCO)
    folder = tempfile.mkdtemp(prefix="pa-snmpread-debug-")
    path = snmpread.save_debug(folder, f)
    text = Path(path).read_text(encoding="utf-8")
    check("debug JSON is written and loads", json.loads(text)["name"] == "C449_2960S" and path.endswith("-snmp.json"))
    check("collect still has the OID names", collect.IF_ADMIN == snmpread.IF_ADMIN == "1.3.6.1.2.1.2.2.1.7"
          and collect.IF_IN_ERR == "1.3.6.1.2.1.2.2.1.14" and collect.SYS_UPTIME == "1.3.6.1.2.1.1.3")
    check("snmprec still works", S.snmprec(S.catalyst_stack()[None]).count("\n") > 100)
    check("SWITCHES still there", len(S.SWITCHES) == 3)

DAY = 86400


def _facts(kind="cisco_ios", uptime_days=100, ticks=None, ports=None, **over):
    ticks = int(uptime_days * DAY * 100) if ticks is None else ticks
    f = {"address": "10.0.1.11", "type": kind, "name": "SW-1", "descr": "", "location": "Room 1",
         "uptime_s": int(uptime_days * DAY), "uptime_ticks": ticks, "chassis_mac": "", "hardware": [],
         "members": [], "ports": {}, "vlan_names": {}, "poe_budget": {}, "config_changed_s": None,
         "neighbors": [], "macs": [], "arp": {}, "missing": [], "problem": ""}
    for name, kw in (ports or {}).items():
        port = {"ifindex": 1, "description": "", "admin": "up", "oper": "down", "speed": None, "duplex": "",
                "last_change": None, "in_octets": None, "out_octets": None, "in_err": None, "out_err": None,
                "vlan": "10", "voice_vlan": "", "tagged": [], "poe": ""}
        port.update(kw)
        f["ports"][name] = port
    f.update(over)
    return f


NOW = datetime(2026, 12, 9, 12, 0)


def _one(facts, name="Gi1/0/1", seen_up=None, months=3):
    ports = snmpread.analyzer_ports(facts, seen_up=seen_up, now=NOW,
                                    threshold_days=months * analyzer.DAYS_PER_MONTH)
    p = [x for x in ports if x["port"] == analyzer.short_port(name)][0]
    return analyzer.classify(p, months * analyzer.DAYS_PER_MONTH, months)


def test_analyzer_ports():
    print("Port Analyzer over SNMP")
    f = _facts(ports={"Gi1/0/1": {"oper": "up", "description": "phone"}})
    p = _one(f)
    check("up port is ACTIVE", p["result"] == "ACTIVE" and p["status"] == "up" and p["description"] == "phone"
          and p["vlan"] == "10", p)
    f = _facts(ports={"Gi1/0/1": {"last_change": 1000}})
    p = _one(f)
    check("down with ifLastChange: days ago, ends (SNMP)",
          abs(p["last_used_days"] - (100 - 0.0001)) < 0.001 and p["how"].endswith("(SNMP)")
          and p["status"] == "down" and p["result"] == "INACTIVE", p)
    check("how says days ago", p["how"] == "Went down 100 days ago (SNMP)", p["how"])
    f = _facts(ports={"Gi1/0/1": {"admin": "down", "last_change": 1000}})
    check("admin down is disabled", _one(f)["status"] == "disabled")
    f = _facts(ports={"Gi1/0/1": {"last_change": 0}})
    p = _one(f)
    check("ifLastChange 0 is never, window = uptime", p["never"] and p["last_used_days"] is None
          and abs(p["window_days"] - 100) < 0.001 and p["result"] == "INACTIVE"
          and p["how"] == "Down since the switch started (SNMP)", p)
    f = _facts(uptime_days=60, ports={"Gi1/0/1": {"last_change": 0}})
    check("months 6, uptime 60 days, never: UNSURE", _one(f, months=6)["result"] == "UNSURE")
    f = _facts(ports={"Gi1/0/1": {"last_change": 0}}, uptime_s=None)
    p = _one(f)
    check("never with unknown uptime: window None, UNSURE", p["window_days"] is None and p["result"] == "UNSURE")
    # Dell
    f = _facts("dell_powerconnect", ports={"Gi1/0/1": {"last_change": 5, "in_octets": 0, "out_octets": 0}})
    p = _one(f)
    check("Dell zero octets: never since start", p["never"] and p["result"] == "INACTIVE"
          and p["how"] == "No traffic since the switch started (SNMP)", p)
    f = _facts("dell_powerconnect", ports={"Gi1/0/1": {"last_change": 5, "in_octets": 9, "out_octets": 0}})
    p = _one(f)
    check("Dell with traffic: UNSURE", p["result"] == "UNSURE" and not p["never"] and p["last_used_days"] is None, p)
    f = _facts("dell_powerconnect", ports={"Gi1/0/1": {"last_change": 5, "in_octets": None, "out_octets": None}})
    check("Dell with no counters: UNSURE", _one(f)["result"] == "UNSURE")
    # wrap
    f = _facts(ticks=1000, ports={"Gi1/0/1": {"last_change": 5000}})
    p = _one(f)
    check("ifLastChange past sysUpTime: UNSURE, couldn't tell", p["result"] == "UNSURE" and not p["never"]
          and p["last_used_days"] is None and "couldn't tell" in p["how"] and p["how"].endswith("(SNMP)"), p)
    f = _facts(ports={"Gi1/0/1": {"last_change": 5000}})
    f["uptime_ticks"] = None
    check("no uptime ticks: UNSURE", _one(f)["result"] == "UNSURE")
    # seen_up
    f = _facts(uptime_days=300, ports={"Gi1/0/1": {"last_change": 100 * DAY * 100 // 2}})   # SNMP: 200 days... see below
    snmp_days = _one(f)["last_used_days"]
    seen = {"Gi1/0/1": NOW - timedelta(days=3)}
    p = _one(f, seen_up=seen)
    check("seen_up 3 days ago beats the SNMP answer", snmp_days > 100 and abs(p["last_used_days"] - 3) < 0.01
          and not p["never"] and p["how"] == "Seen up on 2026-12-06 (earlier runs)"
          and p["result"] == "ACTIVE", (snmp_days, p))
    p = _one(f, seen_up={"Gi1/0/1": NOW - timedelta(days=290)})
    check("an older seen_up loses", p["how"].endswith("(SNMP)") and abs(p["last_used_days"] - snmp_days) < 0.01, p)
    f = _facts(ports={"Gi1/0/1": {"last_change": 5000}})
    f["uptime_ticks"] = None
    p = _one(f, seen_up=seen)
    check("seen_up fills in when SNMP says nothing", abs(p["last_used_days"] - 3) < 0.01, p)
    f = _facts(ports={"Gi1/0/1": {"oper": "up"}})
    p = _one(f, seen_up=seen)
    check("a port up now ignores seen_up", p["status"] == "up" and p["last_used_days"] is None
          and p["result"] == "ACTIVE")
    f = _facts(ports={"Gi1/0/1": {"last_change": 0}})
    p = _one(f, seen_up=seen)
    check("seen_up beats never", not p["never"] and abs(p["last_used_days"] - 3) < 0.01)

    f = _facts(uptime_days=600, ticks=100 * DAY * 100 // 10, ports={"Gi1/0/1": {"last_change": 1000}})
    p = _one(f)
    check("wrapped sysUpTime (engine time 600 days) with small ifLastChange: UNSURE, not ACTIVE",
          p["result"] == "UNSURE" and p["last_used_days"] is None and not p["never"]
          and "couldn't tell" in p["how"], p)
    from datetime import timezone
    f = _facts(uptime_days=300, ports={"Gi1/0/1": {"last_change": 100 * DAY * 100 // 2}})
    aware = {"Gi1/0/1": datetime.now(timezone.utc) - timedelta(days=3)}
    p = snmpread.analyzer_ports(f, seen_up=aware)[0]
    check("a timezone-aware seen_up doesn't raise", p["how"].startswith("Seen up on") and p["last_used_days"] < 4, p)


def test_undated_seen_up():
    """A seen_up date may only make a port more active: an old one never turns an undated port Inactive."""
    print("seen_up never makes an undated port Inactive")
    old = {"Gi1/0/1": NOW - timedelta(days=300)}
    f = _facts("dell_powerconnect", ports={"Gi1/0/1": {"in_octets": 9, "out_octets": 5}})
    threshold = 6 * analyzer.DAYS_PER_MONTH
    sw_ ={"address": "10.0.2.12", "type": "dell_powerconnect", "protocol": "telnet", "building": "B",
           "location": "", "name": ""}
    info = snmpread.check_switch(sw_, None, 6, {}, facts=f, seen_up=old)
    check("check_switch: the same port is UNSURE", info["ports"][0]["result"] == "UNSURE", info["ports"])
    f2 = _facts(uptime_days=400, ports={"Gi1/0/1": {"last_change": 0}})
    info = snmpread.check_switch(dict(sw_, type="cisco_ios"), None, 6, {}, facts=f2, seen_up=old)
    check("never=True with an old seen_up: dated by it, as before (INACTIVE)",
          info["ports"][0]["result"] == "INACTIVE" and info["ports"][0]["how"].startswith("Seen up on"),
          info["ports"])

    import topology
    folder = Path(tempfile.mkdtemp(prefix="pa-snmpread-undated-"))
    hist = topology.empty_history("10.0.2.12")
    hist["ports"]["Gi1/0/1"] = {"last_seen_up": (datetime.now() - timedelta(days=300)).isoformat(timespec="seconds")}
    topology.save_history(folder, "10.0.2.12", hist)
    dell_facts = _facts("dell_powerconnect", ports={"Gi1/0/1": {"in_octets": 9, "out_octets": 5},
                                                    "Gi1/0/2": {"oper": "up"}})
    dell_facts["address"] = "10.0.2.12"
    real = snmpread.read
    snmpread.read = lambda sw, c, st: dell_facts
    try:
        res = portdocs._document_snmp(sw_, {"creds": {}, "settings": {}}, 6, None, history_dir=folder)
    finally:
        snmpread.read = real
    rows = {r["interface"]: r for r in res["rows"]}
    check("Port documentation over SNMP: the Dell port with a 300-day-old history entry is Unsure",
          rows.get("Gi1/0/1", {}).get("result") == "Unsure", rows.get("Gi1/0/1") or res["problem"])

    p = snmpread.analyzer_ports(f, seen_up=old, now=NOW, threshold_days=threshold)[0]
    p = analyzer.classify(p, threshold, 6)
    check("analyzer_ports: Dell with traffic and a 300-day-old seen_up is UNSURE, not INACTIVE",
          p["result"] == "UNSURE" and p["last_used_days"] is None and not p["never"], p)
    check("the how text names the last time it was seen up", "2026-02-12" in p["how"], p["how"])
    recent = {"Gi1/0/1": NOW - timedelta(days=3)}
    p = snmpread.analyzer_ports(f, seen_up=recent, now=NOW, threshold_days=threshold)[0]
    check("a recent seen_up still makes an undated port Active",
          analyzer.classify(p, threshold, 6)["result"] == "ACTIVE", p)


def test_check_switch():
    print("snmpread.check_switch")
    sw_ = {"address": "10.0.1.11", "type": "cisco_ios", "protocol": "telnet", "building": "B", "location": "",
           "name": ""}
    f = _facts(ports={"Gi1/0/2": {"last_change": 0}, "Gi1/0/1": {"oper": "up"}, "Gi1/0/10": {"last_change": 1000}})
    real = switches.connect

    def boom(*a, **k):
        raise AssertionError("opened a CLI session")
    switches.connect = boom
    try:
        info = snmpread.check_switch(sw_, None, 6, {}, facts=f)
    finally:
        switches.connect = real
    check("info has analyzer's keys", set(info) >= {"name", "address", "type", "protocol", "building", "location",
          "uptime_days", "ports", "problem", "debug_file", "hostname", "snmp_location"}, sorted(info))
    check("protocol snmp, hostname, location", info["protocol"] == "snmp" and info["hostname"] == "SW-1"
          and info["snmp_location"] == "Room 1" and info["location"] == "Room 1" and info["name"] == "SW-1", info)
    check("ports sorted and classified", [p["port"] for p in info["ports"]] == ["Gi1/0/1", "Gi1/0/2", "Gi1/0/10"]
          and info["ports"][0]["result"] == "ACTIVE" and info["uptime_days"] == 100.0 and info["problem"] == "",
          info["ports"])
    info = snmpread.check_switch(sw_, None, 6, {}, facts=_facts(problem="No answer."))
    check("facts problem -> info problem, no ports", info["problem"] == "No answer." and info["ports"] == [])
    f = _facts(ports={"Gi1/0/1": {}})
    f["uptime_s"] = None
    info = snmpread.check_switch(sw_, None, 6, {}, facts=f)
    check("no uptime -> problem", info["problem"] == "Read the switch over SNMP, but its uptime couldn't be read."
          and len(info["ports"]) == 1, info["problem"])
    folder = tempfile.mkdtemp(prefix="pa-snmpread-chk-")
    info = snmpread.check_switch(sw_, None, 6, {}, debug_dir=folder, facts=_facts())
    check("no ports -> problem and debug file", info["problem"] == "Read the switch over SNMP, but no ports came "
          "back. Is SNMP allowed to see the interface tables?" and info["debug_file"].endswith("-snmp.json")
          and Path(info["debug_file"]).exists(), info)
    calls = []
    real_read = snmpread.read
    snmpread.read = lambda s, c, st: calls.append((s, c, st)) or _facts(problem="down")
    try:
        info = snmpread.check_switch(sw_, "creds", 6, {"timeout": 3})
    finally:
        snmpread.read = real_read
    check("reads with snmpread.read when no facts",
          calls == [(sw_, "creds", {"timeout": 3})] and info["problem"] == "down")


KEYS_21 = [key for _, key in portdocs.COLUMNS]


def test_documentation():
    print("Port documentation, LLDP and map data")
    sw = S.catalyst_stack()
    f = snmpread.read_facts(S.walker(sw), CISCO)
    out = snmpread.document_switch(CISCO, None, 6, {}, now=NOW, facts=f)
    check("result keys and no problem", sorted(out) == sorted(["name", "rows", "problem", "macs", "hostname",
                                                              "snmp_location"]) and out["problem"] == "", out["problem"])
    check("name, hostname and SNMP location", out["name"] == "C449_2960S" and out["hostname"] == "C449_2960S"
          and out["snmp_location"] == "C449 closet")
    rows = {r["interface"]: r for r in out["rows"]}
    check("a row per port", sorted(rows) == sorted(f["ports"]), sorted(rows))
    r = rows["Gi1/0/1"]
    check("every CSV key and the private ones", all(k in r for k in KEYS_21 + ["_vlan", "_key"]), sorted(r))
    check("21+ CSV columns come from portdocs.COLUMNS", len(KEYS_21) == 22 and "macs" in KEYS_21)
    check("tagged is the voice VLAN with its name", r["tagged"] == "40 Voice", r["tagged"])
    check("VLAN, name, status, speed, duplex", (r["vlan"], r["vlan_name"], r["status"], r["speed"], r["duplex"])
          == ("10", "Data", "connected", "1000", "Full"), r)
    check("location comes from the switch when the list has none", r["location"] == "C449 closet"
          and r["snmp_location"] == "C449 closet" and r["switch"] == "C449_2960S" and r["address"] == "10.0.1.11")
    check("member and port", (r["member"], r["port"]) == ("1", "1"), (r["member"], r["port"]))
    check("power Yes only when delivering", r["power"] == "Yes" and rows["Gi1/0/2"]["power"] == ""
          and rows["Gi2/0/1"]["power"] == "")
    want = {m["mac"] for m in f["macs"] if m["port"] == "Gi1/0/1"}
    check("MACs on the port from facts", want and r["mac_count"] == len(want)
          and r["macs"] == ", ".join(sorted(want)), (r["macs"], want))
    check("a trunk says so and tags its VLANs", rows["Gi1/1/1"]["macs"] == "Trunk port" and rows["Gi1/1/1"]["mac_count"] == "")
    check("last active is a date for an up port and for a port down 6400 s", r["last_active"] == "2026-12-09"
          and rows["Gi1/0/4"]["last_active"] == "2026-12-09", (r["last_active"], rows["Gi1/0/4"]["last_active"]))
    check("total MAC count", out["macs"] == sum(x["mac_count"] or 0 for x in out["rows"]) and out["macs"] > 0)
    csv = portdocs.csv_text(out["rows"])
    check("goes through the CSV writer", csv.startswith("Switch,Address") and "40 Voice" in csv)

    f2 = _facts(ports={"Gi1/0/1": {"vlan": "trunk", "tagged": ["10", "99"]}, "Gi1/0/2": {"speed": None}},
                vlan_names={"10": "Data"}, macs=[{"mac": "0011.2233.4455", "port": "Gi1/0/2", "vlan": 10}])
    rows2 = {x["interface"]: x for x in snmpread.document_switch(CISCO, None, 6, {}, now=NOW, facts=f2)["rows"]}
    check("trunk tagged VLANs joined with names where known", rows2["Gi1/0/1"]["tagged"] == "10 Data, 99", rows2["Gi1/0/1"])
    check("no speed -> ''", rows2["Gi1/0/2"]["speed"] == "")

    out = snmpread.document_switch(CISCO, None, 6, {}, now=NOW, facts=_facts(problem="No answer."))
    check("facts problem -> problem, no rows", out["problem"] == "No answer." and out["rows"] == [], out)
    out = snmpread.document_switch(CISCO, None, 6, {}, now=NOW, facts=_facts())
    check("no ports -> a problem", out["rows"] == [] and out["problem"].startswith("Read over SNMP, but no ports"), out["problem"])
    out = snmpread.document_switch(CISCO, None, 6, {}, now=NOW, facts=_facts(ports={"Gi1/0/1": {}}, macs_ok=False))
    check("no MACs -> the column is empty, said so", out["problem"] == "The MAC address table couldn't be read over "
          "SNMP, so that column is empty.", out["problem"])

    # ---- LLDP ----
    data = snmpread.lldp_switch(CISCO, None, {}, facts=f)
    real = lldp.document(CISCO, None)
    check("same keys as lldp.document", sorted(data) == sorted(real), sorted(data))
    ports = {p["port"]: p for p in data["ports"]}
    check("ports with status words and vlan", ports["Gi1/0/1"]["status"] == lldp.status_word("up")
          and ports["Gi1/0/4"]["status"] == lldp.status_word("down") and ports["Gi1/0/1"]["vlan"] == "10"
          and ports["Gi1/0/1"]["description"] == "C449-12 phone", ports["Gi1/0/1"])
    phone = [d for d in ports["Gi1/0/1"]["neighbors"] if d["kind"] == "phone"]
    check("the CDP phone is on Gi1/0/1", len(phone) == 1 and phone[0]["name"] == "SEP001122334401", ports["Gi1/0/1"]["neighbors"])
    check("counts, hostname, location", data["counts"]["phone"] == 1 and data["hostname"] == "C449_2960S"
          and data["snmp_location"] == "C449 closet" and data["location"] == "C449 closet" and data["problem"] == ""
          and data["name"] == "C449_2960S", data["counts"])
    check("the list's location wins", snmpread.lldp_switch({**CISCO, "location": "Room 9"}, None, {}, facts=f)["location"]
          == "Room 9")
    odd = _facts(ports={"Gi1/0/1": {}}, neighbors=[{"local": "Gi0/0", "source": "LLDP", "name": "SW-9", "chassis": "",
                                                    "port": "Gi1/0/48", "ip": "10.0.9.9", "caps": "B", "platform": "",
                                                    "model": "", "kind": "network"}])
    data = snmpread.lldp_switch(CISCO, None, {}, facts=odd)
    check("a neighbor on an unlisted port adds the port", [p["port"] for p in data["ports"]] == ["Gi0/0", "Gi1/0/1"]
          and data["ports"][0]["neighbors"][0]["name"] == "SW-9", data["ports"])
    data = snmpread.lldp_switch(CISCO, None, {}, facts=_facts(ports={"Gi1/0/1": {}}, lldp_ok=False))
    check("no neighbors at all -> is LLDP on?", data["problem"] == "LLDP (and CDP) gave nothing over SNMP. "
          "Is LLDP turned on (lldp run)?", data["problem"])
    data = snmpread.lldp_switch(CISCO, None, {}, facts=_facts())
    check("no ports -> a problem", data["problem"] == "Read over SNMP, but no ports came back.", data["problem"])
    data = snmpread.lldp_switch(CISCO, None, {}, facts=_facts(problem="No answer."))
    check("facts problem", data["problem"] == "No answer." and data["ports"] == [])

    # ---- the network map ----
    m, why = snmpread.map_read(CISCO, None, {}, facts=f)
    check("map_read: no problem", why == "")
    check("map_read keys", {"hostname", "model", "macs", "location", "neighbors"} <= set(m), sorted(m))
    check("model from the hardware, MAC from the chassis", m["model"] == "WS-C2960S-48FPS-L"
          and m["macs"] == {"0011.2233.9999"} and m["hostname"] == "C449_2960S" and m["location"] == "C449 closet")
    check("only network gear as neighbors: the core uplink", [n["name"] for n in m["neighbors"]] == ["CORE-1"]
          and m["neighbors"][0]["local"] == "Gi1/1/1", m["neighbors"])
    check("arp is ip -> mac, sightings are the MAC table", m["arp"] and all(k.count(".") == 3 for k in m["arp"])
          and len(m["sightings"]) == len(f["macs"]))

    outputs = {"prompt": "SW-1", "version": "Model Number : WS-C2960X-48FPD-L\n", "cdp": "", "lldp": "", "location": "Rm 1"}
    r = network.read_from_outputs(outputs, "cisco_ios")
    check("read_from_outputs: the same keys", r["hostname"] == "SW-1" and r["model"] == "WS-C2960X-48FPD-L"
          and r["location"] == "Rm 1" and r["neighbors"] == [] and r["macs"] == set(), r)

    # ---- fix round 1 ----
    info = snmpread.check_switch(CISCO, None, 6, {}, facts=f)
    gi4 = [p for p in info["ports"] if p["port"] == "Gi1/0/4"][0]
    check("a down Catalyst port: a real last use and 'Went down'", gi4["last_used_days"] is not None
          and "Went down today (SNMP)" in gi4["how"], gi4)
    check("the facts keep the tracker's flags", f["macs_ok"] is True and f["mac_problem"] == "" and f["lldp_ok"] is True)
    bad = snmpread.read_facts(S.walker(sw, fail_vlans=(40,)), CISCO)
    check("a partly failed per-VLAN walk keeps the flags", bad["macs_ok"] is False and "VLAN 40" in bad["mac_problem"]
          and bad["macs"], bad["mac_problem"])
    out = snmpread.document_switch(CISCO, None, 6, {}, now=NOW, facts=bad)
    check("documentation shows the partial MAC problem", bad["mac_problem"] in out["problem"] and out["rows"], out["problem"])
    out = snmpread.document_switch(CISCO, None, 6, {}, now=NOW, facts=_facts(
        ports={"Gi1/0/1": {}}, macs_ok=True, mac_problem="", lldp_ok=True))
    check("a readable but empty MAC table is not an error", out["problem"] == "", out["problem"])
    data = snmpread.lldp_switch(CISCO, None, {}, facts=_facts(ports={"Gi1/0/1": {}}, lldp_ok=True))
    check("LLDP answered with nobody attached: no 'is LLDP on' problem", data["problem"] == "", data["problem"])
    data = snmpread.lldp_switch(CISCO, None, {}, facts=_facts(ports={"Gi1/0/1": {}}, lldp_ok=False))
    check("LLDP gave nothing at all", data["problem"].startswith("LLDP (and CDP) gave nothing over SNMP"))
    af = snmpread.read_facts(S.walker(S.aruba(vlans=False)), ARUBA)
    check("the no-VLAN Aruba has a missing note", af["missing"] and af["ports"], af["missing"])
    note = "Not shared over SNMP: VLANs (no VLAN MIB answered)."
    d = snmpread.document_switch(ARUBA, None, 6, {}, now=NOW, facts=af)
    check("documentation says what is missing, ports still there", note in d["problem"] and d["rows"], d["problem"])
    l = snmpread.lldp_switch(ARUBA, None, {}, facts=af)
    check("LLDP page says it too", note in l["problem"] and l["ports"], l["problem"])
    c = snmpread.check_switch(ARUBA, None, 6, {}, facts=af)
    check("the analyzer check doesn't (it doesn't use VLANs to decide)", c["problem"] == "" and c["ports"], c["problem"])
    lost = {**af, "uptime_s": None, "missing": af["missing"] + [{"table": "uptime", "text": "Engine time (no answer: x)"}]}
    with_problem = snmpread.check_switch(ARUBA, None, 6, {}, facts=lost)
    check("added after an existing problem with a space", with_problem["problem"] == "Read the switch over SNMP, "
          "but its uptime couldn't be read. Not shared over SNMP: Engine time (no answer: x).", with_problem["problem"])
    check("map_read gives the reason when it can't read", snmpread.map_read(CISCO, None, {}, facts=_facts(problem="x"))
          == (None, "x"))


CISCO_ONLY = (snmpread.CSW_SWITCH, snmpread.CSW_STACK_PORT, snmpread.VTP_VLAN_NAME, snmpread.VLAN_TRUNK_STATUS,
              T.CISCO_PORT_VLAN, snmpread.VM_VOICE_VLAN, snmpread.CCM_RUNNING_CHANGED)


def test_relevant_notes():
    print("Missing tables: only the ones a tab uses, and no Cisco-only walks on other switches")
    for label, sample, switch in (("Dell", S.dell, DELL), ("Aruba", S.aruba, ARUBA)):
        walked, inner = [], S.walker(sample())

        def walk(oid, vlan=None, inner=inner, walked=walked):
            walked.append(oid)
            return inner(oid, vlan)
        f = snmpread.read_facts(walk, switch)
        check(f"{label}: no Cisco-only table is walked", not [o for o in walked if o in CISCO_ONLY],
              [o for o in walked if o in CISCO_ONLY])
        check(f"{label}: no entity MIB -> a 'hardware' note (for Stack topology only)",
              [m["table"] for m in f["missing"]] == ["hardware"], f["missing"])
        c = snmpread.check_switch(switch, None, 6, {}, facts=f)
        d = snmpread.document_switch(switch, None, 6, {}, now=NOW, facts=f)
        l = snmpread.lldp_switch(switch, None, {}, facts=f)
        _read, why = snmpread.map_read(switch, None, {}, facts=f)
        check(f"{label}: no 'Not shared' on Port Analyzer, Port documentation, LLDP or the map",
              "Not shared" not in c["problem"] + d["problem"] + l["problem"] + why,
              (c["problem"], d["problem"], l["problem"], why))
    walked, inner = [], S.walker(S.catalyst_stack())

    def cisco_walk(oid, vlan=None):
        walked.append(oid)
        return inner(oid, vlan)
    snmpread.read_facts(cisco_walk, CISCO)
    check("a Catalyst still gets its Cisco tables", set(CISCO_ONLY) <= set(walked), set(CISCO_ONLY) - set(walked))

    f = _facts(ports={"Gi1/0/1": {"oper": "up"}}, missing=[
        {"table": t, "text": t.upper()} for t in
        ("hardware", "vlans", "poe", "duplex", "uptime", "last_change", "counters", "stack", "chassis", "config")])
    said = {
        "analyzer": snmpread.check_switch(CISCO, None, 6, {}, facts=f)["problem"],
        "docs": snmpread.document_switch(CISCO, None, 6, {}, now=NOW, facts=f)["problem"],
        "lldp": snmpread.lldp_switch(CISCO, None, {}, facts=f)["problem"],
        "map": snmpread.map_read(CISCO, None, {}, facts=f)[1],
    }
    named = {k: {t for t in ("hardware", "vlans", "poe", "duplex", "uptime", "last_change", "counters", "stack",
                             "chassis", "config") if t.upper() in v.split("SNMP: ")[-1]} for k, v in said.items()}
    check("each tab names only the tables it uses", named == {
        "analyzer": {"uptime", "last_change", "counters"}, "docs": {"vlans", "poe", "duplex"},
        "lldp": {"vlans"}, "map": set()}, named)

    import lldp
    import tempfile as _t
    real = snmpread.read
    snmpread.read = lambda sw, c, st: snmpread.read_facts(S.walker(S.dell()), sw)
    try:
        folder = Path(_t.mkdtemp(prefix="pa-lldp-debug-"))
        data = lldp._read_snmp(DELL, {"creds": {}, "settings": {}}, folder)
    finally:
        snmpread.read = real
    check("LLDP over SNMP: no debug file for a Dell with neighbors and no entity MIB",
          data["problem"] == "" and list(folder.iterdir()) == [], (data["problem"], list(folder.iterdir())))


def main():
    test_relevant_notes()
    test_catalyst_stack()
    test_dell()
    test_nexus()
    test_review_fixes()
    test_aruba()
    test_read()
    test_misc()
    test_analyzer_ports()
    test_undated_seen_up()
    test_check_switch()
    test_documentation()
    print("\nALL PASSED" if ok else "\nSOME CHECKS FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
