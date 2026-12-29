"""
Voice VLAN check: which phones are found, what counts as missing, what's sent, and full runs through the web app on
pretend switches whose config really changes.

    python tests/test_voicevlan.py
"""

import ast
import json
import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("PA_DATA_DIR", tempfile.mkdtemp(prefix="pa-voice-test-"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_configchange as T  # noqa: E402  (the pretend switches and helpers)
import aps  # noqa: E402
import configchange as C  # noqa: E402
import portdesc as D  # noqa: E402
import snmp_samples as SS  # noqa: E402
import snmpread  # noqa: E402
import voicevlan as V  # noqa: E402

check, webapp = T.check, T.webapp
AVAYA, AVAYA2, PC = "ccf9.54aa.0001", "c81f.eaaa.0002", "a4bb.6d12.3401"


def rows(info=None, neighbors=(), macs=(), vendor="cisco_ios", more=None, busy=40, listed=(), **kw):
    """(rows, notes) for a switch where Gi1/0/1 is being looked at and Gi1/0/9 uses voice VLAN 120."""
    ports = {"Gi1/0/1": dict(D._port(voice=""), **(info or {})), "Gi1/0/9": D._port()}
    ports.update(more or {})
    read = V._read("10.0.0.1", "SW", ports, list(neighbors), [("Gi1/0/1", m, v) for m, v in macs], vendor)
    read.update(kw)
    return V.rows_for([read], list(listed), V.DEFAULT_PREFIXES, busy)


def one(*a, **kw):
    got = rows(*a, **kw)[0]
    return got[0] if len(got) == 1 else {"state": f"{len(got)} rows", "on_port": ""}


def finding():
    ok = True
    print("\nFinding the phones")
    ok &= check("52 different prefixes, 6 hex digits each", len(set(V.DEFAULT_PREFIXES)) == 52 and all(aps.prefix_of(p) == p for p in V.DEFAULT_PREFIXES))
    phone = V._phone("Gi1/0/1", AVAYA)
    r = one(neighbors=[phone], macs=[(AVAYA, 20)])
    ok &= check("one that says so, listed once with its MAC address", r["state"] == "missing" and r["phones"] == 1 and "AVXAA0001" in r["on_port"], r)
    ok &= check("a quiet one, by its MAC address", "found by its MAC address" in one(macs=[(AVAYA2, 20), (PC, 20)])["on_port"])
    ok &= check("a computer isn't a phone", rows(macs=[(PC, 20)])[0] == [])
    odd = dict(phone, chassis="0a0b.0c0d.0e01", name="")
    got = rows(neighbors=[dict(odd, model="Avaya J179")], macs=[("0a0b.0c0d.0e01", 20)], more={"Gi1/0/2": D._port(voice="")})
    ok &= check("a prefix that isn't on the list: found when it says Avaya", len(got[0]) == 1 and "Avaya phone" in got[0][0]["on_port"], got)
    a = V._read("10.0.0.1", "A", {"Gi1/0/1": D._port(voice="")}, [dict(odd, model="Avaya J179")], [("Gi1/0/1", "0a0b.0c0d.0e01", 20)])
    b = V._read("10.0.0.2", "B", {"Gi1/0/5": D._port(voice="")}, [], [("Gi1/0/5", "0a0b.0c0d.0e02", 20)])
    ok &= check("...and then the quiet ones like it are found too", len(V.rows_for([a, b], [], V.DEFAULT_PREFIXES)[0]) == 2)
    r = one(neighbors=[dict(odd, model="")])
    ok &= check("a phone that doesn't say who made it is kept, and marked", "maker not known" in r["on_port"], r)
    got = rows(neighbors=[D._nb("Gi1/0/1", "SEP0011AABBCC01", "Port 1", "phone")])
    ok &= check("a Cisco phone is left out, and the report says so", got[0] == [] and "1 phone of another make" in str(got[1]), got)
    dist = D._nb("Gi1/0/1", "C4-DIST-1", "Te1/1/4")
    ok &= check("phones behind another switch aren't on this port", rows(neighbors=[dist], macs=[(AVAYA, 120)])[0] == []
                and rows({"vlan": "trunk"}, macs=[(AVAYA, 120)])[0] == [] and rows(macs=[(AVAYA, 20)] + [(f"0000.0000.{n:04x}", 20) for n in range(9)], busy=8)[0] == [])
    listed = dict(D._nb("Gi1/0/1", "x", kind="other"), ip="10.0.0.9")
    ok &= check("...nor behind one that's only on the switch list", rows(neighbors=[listed], macs=[(AVAYA, 20)], listed=[{"address": "10.0.0.9", "name": "Y"}])[0] == [])
    ok &= check("an Avaya switch isn't a phone", rows(neighbors=[dict(dist, name="ERS-4850", platform="Avaya ERS 4850")])[0] == [])
    return ok


def judging():
    ok = True
    print("\nDoes the port have a voice VLAN?")
    r = one(macs=[(AVAYA, 20)])
    ok &= check("no: with the VLAN this switch's other ports use", (r["state"], r["suggested"], r["fix"]) == ("missing", "120", True), r)
    r = one({"voice_vlan": "120"}, macs=[(AVAYA, 20), (AVAYA, 120)])
    ok &= check("yes", (r["state"], r["voice"], r["why"], r["fix"]) == ("ok", "120", "", False), r)
    ok &= check("yes, but not the usual one: it says so", "Most ports on this switch use 120" in rows({"voice_vlan": "130"}, macs=[(AVAYA, 130)], more={
        "Gi1/0/8": D._port()})[0][0]["why"])
    r = one({"voice_vlan": "120"}, macs=[(AVAYA, 20)])
    ok &= check("yes, but the phone is still in the computers' VLAN", r["state"] == "unused" and "Restart the phone" in r["why"], r)
    ok &= check("...not said when the MAC table was only partly read", one({"voice_vlan": "120"}, macs=[(AVAYA, 20)], mac_problem="Timed out.")["state"] == "ok")
    r = one(macs=[(AVAYA, 120)])
    ok &= check("the phone is in another VLAN: a network-policy profile sets it", (r["state"], r["voice"]) == ("ok", "120"), r)
    r = one({"vlan": "120"}, macs=[(AVAYA, 120)])
    ok &= check("the port itself is in the phone VLAN: nothing to add", r["state"] == "same" and not r["fix"], r)
    ok &= check("a trunk port: can't tell", one({"vlan": "trunk"}, neighbors=[V._phone("Gi1/0/1", AVAYA)])["state"] == "unknown")
    got = rows(macs=[(AVAYA, 20)], voice_ok=False)
    ok &= check("voice VLANs not read: can't tell, never \"none\"", got[0][0]["state"] == "unknown" and "couldn't be read" in " ".join(got[1]), got)
    ok &= check("Cisco's numbers for none and untagged aren't VLANs", one({"voice_vlan": "4095"}, macs=[(AVAYA, 20)])["state"] == "missing"
                and one({"voice_vlan": "4096"}, macs=[(AVAYA, 20)])["state"] == "missing")
    dell = "dell_powerconnect"
    r = one({"vlan": "trunk", "tagged": ["120"]}, macs=[(AVAYA, 120)], vendor=dell)
    ok &= check("a Dell: the one tagged VLAN", (r["state"], r["voice"]) == ("ok", "120"), r)
    r = one(macs=[(AVAYA, 20)], vendor=dell)
    ok &= check("a Dell with none: found, but fixed by hand", r["state"] == "missing" and not r["fix"] and "by hand" in r["why"], r)
    a = V._read("10.0.0.1", "A", {"Gi1/0/1": D._port(voice="")}, [], [("Gi1/0/1", AVAYA, 20)])
    b = V._read("10.0.0.2", "B", {"Gi1/0/1": D._port()}, [], [])
    r = V.rows_for([a, b], [], V.DEFAULT_PREFIXES)[0][0]
    ok &= check("no voice VLAN anywhere on the switch: the building's, when the switch has that VLAN", r["suggested"] == "120" and "building" in r["why"], r)
    a["vlans"] = ["1", "20"]
    r = V.rows_for([a, b], [], V.DEFAULT_PREFIXES)[0][0]
    ok &= check("...and nothing filled in when it doesn't", r["suggested"] == "" and "doesn't seem to have" in r["why"], r)
    ok &= check("LLDP silent on a Catalyst with phones: a note", "lldp run" in str(rows(macs=[(AVAYA, 20)])[1])
                and "lldp run" not in str(rows(neighbors=[V._phone("Gi1/0/1", AVAYA)])[1]))
    stack = snmpread.read_facts(SS.walker(SS.catalyst_stack()), {"address": "x", "type": "cisco_ios"})
    none = SS.catalyst_stack()                       # {VLAN: its tables}; None is the ones every VLAN shares
    none[None] = {k: v for k, v in none[None].items() if not k.startswith(snmpread.VM_VOICE_VLAN)}
    facts = snmpread.read_facts(SS.walker(none), {"address": "x", "type": "cisco_ios"})
    read = aps.switch_read({"address": "x", "type": "cisco_ios"}, stack)
    ok &= check("over SNMP: a switch that gave no voice VLAN table counts as not read", stack["voice_ok"] and not facts["voice_ok"]
                and read["voice_ok"] and "40" in read["vlans"], (stack["voice_ok"], facts["voice_ok"], read["vlans"]))
    ok &= check("a Dell's comes from its tagged VLANs", snmpread.read_facts(SS.walker(SS.dell()), {"address": "x", "type": dell})["voice_ok"])
    return ok


CONFIG = """
version 15.2
network-policy profile 5
 voice vlan 120 cos 5
!
interface GigabitEthernet1/0/1
 description desk
 switchport access vlan 20
!
interface GigabitEthernet1/0/2
 switchport access vlan 20
 switchport voice vlan 120
!
interface GigabitEthernet1/0/3
 switchport access vlan 20
 network-policy 5
!
interface GigabitEthernet1/0/4
 switchport access vlan 20
 switchport port-security maximum 2
 switchport port-security
!
interface GigabitEthernet1/0/5
 switchport mode trunk
!
interface GigabitEthernet1/0/6
 switchport access vlan 120
!
interface GigabitEthernet1/0/7
 switchport access vlan 20
 channel-group 1 mode active
!
interface GigabitEthernet1/0/8
 no switchport
 ip address 10.9.9.1 255.255.255.0
!
interface GigabitEthernet1/0/9
 switchport access vlan 20
 switchport port-security maximum 3
 switchport port-security
!
line vty 0 4
 transport input telnet
"""


def sending():
    ok = True
    print("\nWhat's sent")

    def plan(*ports, vlan="120"):
        return V.plan_add([{"port": f"Gi1/0/{p}", "vlan": vlan} for p in ports])(C.entries(CONFIG))
    ok &= check("one line, inside its port", plan(1).get("lines") == ["interface GigabitEthernet1/0/1", "switchport voice vlan 120", "exit"])
    ok &= check("a port that has it already is skipped", plan(1, 2).get("lines") == plan(1)["lines"] and plan(2)["state"] == "nochange")
    for port, why, vlan in ((2, "already has", "130"), (3, "network-policy", "120"), (4, "port security for 2 devices", "120"), (5, "is a trunk", "120"),
                            (6, "is in VLAN 120 itself", "120"), (7, "part of a bundle", "120"), (8, "routed port", "120"), ):
        got = plan(1, port, vlan=vlan)
        ok &= check(f"nothing is sent to the switch when a port {why}", "lines" not in got and why in got["detail"] and f"Gi1/0/{port}" in got["detail"], got)
    ok &= check("...or a port that isn't there", "couldn't be found" in V.plan_add([{"port": "Te9/9/9", "vlan": "120"}])(C.entries(CONFIG))["detail"])
    ok &= check("port security with room for 3 is fine", "lines" in plan(9))
    todo, after = plan(1), C.entries(CONFIG.replace(" description desk\n", " description desk\n switchport voice vlan 120\n"))
    ok &= check("afterwards it checks the line is there, and that nothing went", "didn't get" in todo["check"](C.entries(CONFIG), [])
                and todo["check"](after, []) == "" and "1 other line" in todo["check"](after, [((), "x")]))
    read = D._read("a", "b", {f"Gi1/0/{n}": {"vlan": "20"} for n in (1, 2, 3)}, [])
    V.with_config(read, {"config": CONFIG, "vlans": "VLAN Name\n20   Data   active\n120  Voice  active"})
    ok &= check("logged in: the voice VLAN from the port, or from its network-policy profile", [p["voice_vlan"] for p in read["ports"].values()] == ["", "120", "120"]
                and read["voice_ok"] and read["vlans"] == ["20", "120"], read)
    read = dict(D._read("a", "b", {"1/g1": {"vlan": ""}, "1/g2": {"vlan": ""}}, []), type="dell_powerconnect")
    V.with_config(read, {"config": "voice vlan id 120\ninterface ethernet 1/g1\nswitchport access vlan 20\nvoice vlan enable\nexit\n"
                                   "interface ethernet 1/g2\nswitchport access vlan 20\nexit\n"})
    ok &= check("a Dell's config: its switch-wide voice VLAN on the ports that turn it on", [(p["vlan"], p["voice_vlan"]) for p in read["ports"].values()]
                == [("20", "120"), ("20", "")], read)
    read = V.with_config(D._read("a", "b", {"Gi1/0/1": {}}, []), {"config": ""})
    ok &= check("a config it isn't allowed to see: not read, so can't tell", read["voice_ok"] is False)
    return ok


STATUS = """
Port      Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1   desk               connected    20         a-full a-1000 10/100/1000BaseTX
Gi1/0/2                      connected    20         a-full a-1000 10/100/1000BaseTX
Gi1/0/4                      connected    20         a-full a-1000 10/100/1000BaseTX
"""
MACS = """
          Mac Address Table
-------------------------------------------
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
  20    ccf9.54aa.0001    DYNAMIC     Gi1/0/1
  20    a4bb.6d12.3401    DYNAMIC     Gi1/0/1
 120    c81f.eaaa.0002    DYNAMIC     Gi1/0/2
  20    c81f.eaaa.0004    DYNAMIC     Gi1/0/4
"""
VLANS = """
VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
20   Data                             active    Gi1/0/1
120  Voice                            active
"""


def checked(body):
    """Start a check and wait for it: the job, with its saved report's data."""
    time.sleep(1.1)                                  # reports are saved in folders named to the second
    r = T.post("/api/voice/run", dict(T.LOGIN, **body))
    if r.status_code != 200:
        return dict(r.get_json(), status=r.status_code)
    for _ in range(600):
        job = T.get("/api/voice/job").get_json()
        if job["state"] != "running":
            if job.get("report_file"):
                job["run"] = Path(job["report_file"]).name
                job["data"] = json.loads((webapp.VOICE_DIR / job["run"] / "data.json").read_text(encoding="utf-8"))
            return job
        time.sleep(0.1)
    raise SystemExit("the check never finished")


def web():
    ok = True
    print("\nThrough the web app")
    lab = T.Lab()
    a, b = lab.add("SW-A", CONFIG), lab.add("SW-B", CONFIG)
    for cli in (a, b):
        cli.outputs.update({"show interfaces status": STATUS, "show mac address-table dynamic": MACS, "show vlan brief": VLANS})
    lab.save()
    T.F.save_login()
    at_a, at_b = lab.at("SW-A")[0], lab.at("SW-B")[0]
    real_read = snmpread.read
    snmpread.read = lambda switch, creds, settings: snmpread._empty(switch, "No answer.")
    try:
        job = checked({"scope": "", "read": "snmp"})
        ok &= check("over SNMP only, a switch that doesn't answer is listed and never logged into",
                    job["state"] == "done" and len(job["data"]["failed"]) == 2 and not a.commands, job)
        job = checked({"scope": "", "read": "cli"})
        want = [("Gi1/0/1", "missing", "120"), ("Gi1/0/2", "ok", ""), ("Gi1/0/4", "missing", "120")]
        ok &= check("the whole network, logged in: each port with a phone", [(r["switch"], r["port"], r["state"], r["suggested"]) for r in job["data"]["rows"]]
                    == [(s,) + w for s in ("SW-A", "SW-B") for w in want], job)
        ok &= check("checking only looks", not any(c.startswith("conf") for cli in (a, b) for c in cli.commands), a.commands)
        run = job["run"]
        one_switch = checked({"scope": "s:" + at_a, "read": "cli"})
        ok &= check("one switch at a time", {r["address"] for r in one_switch["data"]["rows"]} == {at_a} and one_switch["data"]["read"] == 1)
        ok &= check("a scope that matches nothing", checked({"scope": "b:Nowhere"})["status"] == 400)
        page, csv = T.get("/voice/view/" + run).get_data(as_text=True), T.get("/voice/download/" + run).get_data()
        ok &= check("the report's page and CSV", "ccf9.54aa.0001" in page and 'id="goBtn"' in page and csv.startswith(b"\xef\xbb\xbf") and b"No voice VLAN" in csv)
        ok &= check("it's on the list of reports", T.get("/api/voice/runs").get_json()["total"] == 3)

        send, pick = "/api/voice/send", {"address": at_a, "port": "Gi1/0/1", "vlan": "120"}
        body = {"run": run, "picks": [pick, dict(pick, address=at_b)]}
        r = T.post("/api/voice/preview", dict(T.LOGIN, **body)).get_json()
        ok &= check("the preview shows each line", r["ok"] and r["switches"][0]["ports"] == [{"port": "Gi1/0/1", "line": "switchport voice vlan 120"}], r)
        before = len(a.commands)
        for name, bad in (("without the confirm", {}), ("a port that isn't in the report", {"confirm": True, "picks": [dict(pick, port="Gi1/0/9")]}),
                          ("a port that has one", {"confirm": True, "picks": [dict(pick, port="Gi1/0/2")]}),
                          ("a VLAN that isn't on the switch", {"confirm": True, "picks": [dict(pick, vlan="130")]}),
                          ("the port's own VLAN", {"confirm": True, "picks": [dict(pick, vlan="20")]}),
                          ("not a VLAN number", {"confirm": True, "picks": [dict(pick, vlan="120\nshutdown")]}), ("no VLAN", {"confirm": True, "picks": [dict(pick, vlan="")]}),
                          ("4095", {"confirm": True, "picks": [dict(pick, vlan="4095")]}), ("nothing ticked", {"confirm": True, "picks": []}),
                          ("a report that isn't there", {"confirm": True, "run": "../../x"}), ("no password", {"confirm": True, "password": ""})):
            r = T.post(send, dict(T.LOGIN, **dict(body, **bad)))
            ok &= check(f"refused: {name}", r.status_code == 400 and r.get_json()["problems"], r.get_json())
        ok &= check("...and no switch was touched", len(a.commands) == before)
        job = T.run(send, dict(body, confirm=True))
        tree = dict((h, k) for h, k in a.tree)
        ok &= check("added and saved on both", T.states(job) == {"SW-A": "changed", "SW-B": "changed"} and a.saves == b.saves == 1
                    and tree["interface GigabitEthernet1/0/1"] == ["description desk", "switchport access vlan 20", "switchport voice vlan 120"], job)
        job = T.run(send, dict(body, confirm=True, picks=[dict(pick, port="Gi1/0/4")]))
        ok &= check("a port whose port security is too tight: left alone, and it says why", T.states(job) == {"SW-A": "problem"} and a.saves == 1
                    and "port security" in job["by"]["SW-A"]["detail"], job)
        data = checked({"scope": "s:" + at_a, "read": "cli"})["data"]
        ok &= check("checked again: the port has it now, and the phone hasn't moved yet", data["rows"][0]["state"] == "unused", data["rows"][0])
        webapp.save_switches([r for r in lab.rows if r["name"] != "SW-B"])
        r = T.post(send, dict(T.LOGIN, run=run, confirm=True, picks=[dict(pick, address=at_b)]))
        ok &= check("a switch taken off the list can't be changed", r.status_code == 400 and "isn't on your switch list" in str(r.get_json()))
        ok &= check("another site can't use it, and only JSON gets in", T.client.post(send, json={}, headers={"Host": "evil.example"}).status_code == 403
                    and T.client.post(send, data="x", headers=T.HOST).status_code == 415)
        ok &= check("a bad prefix is refused", T.post("/api/voice/prefixes", {"text": "00:1B"}).status_code == 400)
        T.post("/api/voice/prefixes", {"text": "00:1B:4F"})
        ok &= check("a changed prefix list is used", not checked({"scope": "s:" + at_a, "read": "cli"})["data"]["rows"])
        ok &= check("...and Avaya's list comes back", len(T.post("/api/voice/prefixes", {"reset": True}).get_json()["prefixes"]) == 52)
        files = "".join(p.read_text(encoding="utf-8") for d in (webapp.VOICE_DIR, webapp.CONFIG_DIR) for p in d.rglob("*") if p.is_file())
        ok &= check("no password in anything saved", "sw-pass" not in files and "SW-A" in files)
        ok &= check("a report can be deleted", T.post("/api/saved/delete", {"kind": "voice", "name": run}).status_code == 200
                    and T.get("/voice/view/" + run).status_code == 404)
        demo = T.get("/voice/demo").get_data(as_text=True)
        ok &= check("the made-up report, with nothing to change", "Made-up switches" in demo and 'id="goBtn"' not in demo)
    finally:
        snmpread.read = real_read
        lab.close()
    return ok


def main():
    ast.parse((T.ROOT / "src/voicevlan.py").read_text(encoding="utf-8"), feature_version=(3, 9))
    results = [finding(), judging(), sending(), web()]
    print("\nALL PASSED" if all(results) else "\nSOME CHECKS FAILED")
    return all(results)


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
