"""
The shared SNMP reader: made-up switches in, plain facts out.

    python tests/test_snmpread.py

No switch is asked anything: the switches are made-up SNMP tables (tests/snmp_samples.py).
"""

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ["PA_DATA_DIR"] = tempfile.mkdtemp(prefix="pa-snmpread-test-")

import snmp_samples as S  # noqa: E402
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
    check("uptime from the engine time, ticks kept", f["uptime_s"] == 8639000 and f["uptime_ticks"] == 8640000)
    check("config changed seconds ago", f["config_changed_s"] == 6400, f["config_changed_s"])
    check("chassis MAC", f["chassis_mac"] == "0011.2233.9999", f["chassis_mac"])
    check("port state, speed, counters", p["Gi1/0/1"]["admin"] == "up" and p["Gi1/0/4"]["oper"] == "down"
          and p["Gi1/0/1"]["speed"] == 1000 and p["Gi1/0/1"]["in_octets"] == 5001 and p["Gi1/0/1"]["in_err"] == 0)
    check("ifLastChange", p["Gi1/0/4"]["last_change"] == 8000000 and p["Gi2/0/1"]["last_change"] == 0)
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
    check("no entity MIB: a note, no members", f["members"] == [] and any("Hardware" in m for m in f["missing"]),
          f["missing"])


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
    check("no untagged table: a note says so", any("untagged" in m for m in f["missing"]), f["missing"])

    sw = S.catalyst_stack()
    sw[None][f"{T.IF_NAME}.8"] = b"Gi2/0/2"              # no vmVlan, no trunk status
    f = snmpread.read_facts(S.walker(sw), CISCO)
    check("Cisco port with no VLAN and no trunk: vlan is empty, not routed", f["ports"]["Gi2/0/2"]["vlan"] == "", f["ports"]["Gi2/0/2"])
    check("... and a note says so", any("neither" in m for m in f["missing"]), f["missing"])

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
    check("add-on walks failing: each table is named", all(any(w in m for m in f["missing"]) for w in
          ("entity", "StackWise", "PoE", "EtherLike", "CONFIG-MAN", "Engine time", "Chassis ID", "VTP", "Trunk")), f["missing"])
    check("add-on walks failing: uptime falls back to sysUpTime", f["uptime_s"] == 86400)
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
    check("no VLAN MIB: a note says so", any("VLAN" in m for m in f["missing"]), f["missing"])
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


def main():
    test_catalyst_stack()
    test_dell()
    test_nexus()
    test_review_fixes()
    test_aruba()
    test_read()
    test_misc()
    print("\nALL PASSED" if ok else "\nSOME CHECKS FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
