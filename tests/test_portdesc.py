"""
Port descriptions: what a description should say, what counts as wrong, what's sent, and full runs through the web app
on pretend switches whose config really changes.

    python tests/test_portdesc.py
"""

import ast
import json
import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("PA_DATA_DIR", tempfile.mkdtemp(prefix="pa-portdesc-test-"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_configchange as T  # noqa: E402  (the pretend switches and helpers)
import configchange as C  # noqa: E402
import portdesc as D  # noqa: E402
import snmpread  # noqa: E402
import tracker  # noqa: E402

check, webapp = T.check, T.webapp
PC, PC2, PHONE = "a4bb.6d12.3401", "a4bb.6d12.3402", "0011.aabb.cc01"
SEP = "SEP0011AABBCC01"


def one(kind="ports", info=None, neighbors=(), macs=(), listed=(), vendor="cisco_ios", **kw):
    """The row for Gi1/0/1 (or the notes when there's none)."""
    read = D._read("10.0.0.1", "SW", {"Gi1/0/1": dict(D._port(), **(info or {}))}, list(neighbors),
                   [{"mac": m, "vlan": v, "port": "Gi1/0/1"} for m, v in macs])
    read["type"], read["arp"] = vendor, kw.pop("arp", {})
    rows, notes = D.rows_for(read, kind, list(listed), **kw)
    return rows[0] if rows else notes


def names():
    ok = True
    print("\nWhat it should say")
    phone = D._nb("Gi1/0/1", SEP, "Port 1", "phone")
    lease = {PC: {"name": "LIB-PC-014", "ip": "10.0.20.14"}}
    r = one(neighbors=[phone], macs=[(PHONE, 120), (PHONE, 20), (PC, 20)], leases=lease)
    ok &= check("the computer first, then the phone, each once", r["suggested"] == f"LIB-PC-014, {SEP}" and len(r["devices"]) == 2, r)
    r = one(neighbors=[phone], macs=[(PC2, 20), (PC, 20), (PHONE, 120)], leases=lease)
    ok &= check("several devices: all of them, named ones first, a MAC address for one with no name",
                r["suggested"] == f"LIB-PC-014, {PC2}, {SEP}" and PC2 in r["why"], r)
    ok &= check("a name from the Device tracker when DHCP has none", one(macs=[(PC, 20)], known={PC: {"name": "FRONT-PC", "kind": "pc"}})
                ["suggested"] == "FRONT-PC")
    ok &= check("DHCP's name before the tracker's", one(macs=[(PC, 20)], leases=lease, known={PC: {"name": "OLD"}})["suggested"] == "LIB-PC-014")
    lldp_pc = D._nb("Gi1/0/1", "real-name.ad.example.edu", "", "pc", source="LLDP", mac="a4:bb:6d:12:34:01")
    ok &= check("its own name before both, without the domain", one(neighbors=[lldp_pc], macs=[(PC, 20)], leases=lease)["suggested"] == "real-name")
    ok &= check("only seen in the voice VLAN: a phone, so it's last", one(macs=[(PHONE, 120), (PC, 20)])["suggested"] == f"{PC}, {PHONE}")
    nomac = D._nb("Gi1/0/1", "", "", "phone", ip="10.0.120.5", source="LLDP")
    r = one(neighbors=[nomac], macs=[(PHONE, 120), (PC, 20)], leases=dict(lease, **{PHONE: {"name": "AVX-7"}}))
    ok &= check("a phone that didn't send its MAC address isn't listed twice", r["suggested"] == "LIB-PC-014, AVX-7", r)
    ap = D._nb("Gi1/0/1", "M101-AP", "bond0", "ap", source="LLDP")
    ok &= check("an access point: only itself, not who's on its Wi-Fi", one(neighbors=[ap], macs=[(PC, 20), (PC2, 20)])["suggested"] == "M101-AP")
    r = one(macs=[(f"0000.0000.{n:04x}", 20) for n in range(9)], busy=8)
    ok &= check("too many devices: probably a switch, so no guess", r["state"] == "unknown" and "9 MAC addresses" in r["why"], r)
    r = one(info={"description": "Old printer"})
    ok &= check("nothing on it: can't tell, never cleared", r["state"] == "unknown" and r["suggested"] == "", r)

    dist = D._nb("Gi1/0/1", "C4-DIST-1.example.edu(FOX1234)", "TenGigabitEthernet1/1/4", ip="10.0.0.9")
    trunk = {"vlan": "trunk"}
    ok &= check("a trunk: the switch and its port there", one("trunks", trunk, [dist], [(PC, 20)])["suggested"] == "C4-DIST-1 Te1/1/4")
    ok &= check("...the same in one switch's ports", one("ports", trunk, [dist], [(PC, 20)])["suggested"] == "C4-DIST-1 Te1/1/4")
    ok &= check("a port to a switch that isn't a trunk is checked too", one("trunks", {}, [dist])["suggested"] == "C4-DIST-1 Te1/1/4")
    ok &= check("a desk port isn't in the trunk check", one("trunks", {}, [phone]) == [])
    nameless = D._nb("Gi1/0/1", "", "001122334455", "other", ip="10.0.0.9", source="LLDP")
    ok &= check("a switch that sends no name: its name on the switch list; a MAC address isn't a port name",
                one("trunks", trunk, [nameless], listed=[{"address": "10.0.0.9", "name": "C4-DIST-1"}])["suggested"] == "C4-DIST-1")
    r = one("trunks", trunk, [], [(PC, 20)])
    ok &= check("a trunk where nothing says who it is: no guess", r["state"] == "unknown" and "nothing on the other end" in r["why"], r)
    dell = one("trunks", {"vlan": "trunk", "tagged": ["120"]}, vendor="dell_powerconnect")
    ok &= check("a Dell phone port (one tagged VLAN) isn't a trunk, and the report says it was left out", "1 port with a tagged" in str(dell), dell)
    many = [(f"0000.0000.{n:04x}", 20) for n in range(8)]
    r = one(macs=many, vendor="dell_powerconnect")
    ok &= check("too long for a Dell: cut, and it says how many more", len(r["suggested"]) <= 64 and r["suggested"].endswith("+5 more"), r["suggested"])
    ok &= check("...and right once it says that", one(info={"description": r["suggested"]}, macs=many, vendor="dell_powerconnect")["state"] == "ok")
    ok &= check("a name can't bring in what a switch would act on", D.tidy('PC?"\n7^') == "PC7")

    print("\nRight, close or wrong")
    for now, want in (("C4-DIST-1 Te1/1/4", "ok"), ("c4-dist-1  te1/1/4", "ok"), ("Uplink to C4-DIST-1 Te1/1/4 jack 9", "close"),
                      ("to C4-DIST-1", "close"), ("C4-DIST-1 Te1/1/40", "close"), ("C4-DIST-10 Te1/1/4", "wrong"), ("UPLINK", "wrong"), ("", "empty")):
        r = one("trunks", dict(trunk, description=now), [dist])
        ok &= check(f"{now!r}: {want}", r["state"] == want, r)
    r = one(info={"description": f"LIB-PC-014, {SEP}"}, neighbors=[phone], macs=[(PHONE, 120)])
    ok &= check("a computer that's asleep doesn't make its port wrong", r["state"] == "close", r)
    return ok


def sending():
    ok = True
    print("\nWhat's sent")
    for text, vendor, bad in (("A" * 65, "dell_powerconnect", "64"), ("what?", "cisco_ios", "?"), ('a "b"', "aruba_mas", '"'), (" ", "cisco_ios", "empty"),
                              ("a\nshutdown", "cisco_ios", "line break"), ("caf\u00e9", "cisco_ios", "\u00e9")):
        got = D.clean(text, vendor)
        ok &= check(f"{text[:12]!r} is refused", got[0] == "" and bad in got[1], got)
    ok &= check("quotes on a Dell or Aruba when it has spaces", D.line_for("A 1", "dell_powerconnect") == 'description "A 1"'
                and D.line_for("A", "aruba_mas") == "description A" and D.line_for("A 1", "cisco_ios") == "description A 1")

    def plan(config, picks, vendor="cisco_ios"):
        return D.plan_update(picks, vendor)(C.entries(config, vendor))
    pick = {"port": "Gi1/0/2", "old": "printer", "new": "NEW"}
    ok &= check("only the description, inside its port", plan(T.IOS, [pick]).get("lines") == ["interface GigabitEthernet1/0/2", "description NEW", "exit"])
    ok &= check("changed since the check: nothing is sent, on any port", "Check again" in plan(T.IOS, [pick, {"port": "Gi1/0/1", "old": "x", "new": "y"}])["detail"])
    ok &= check("a port that isn't there: nothing is sent", "couldn't be found" in plan(T.IOS, [dict(pick, port="Te9/9/9")])["detail"])
    ok &= check("already like that", plan(T.IOS, [dict(pick, new="printer")])["state"] == "nochange")
    long = "x" * 90
    ok &= check("SNMP stops at 64 characters: still the same description",
                "lines" in plan(T.IOS.replace("printer", long), [dict(pick, old=long[:64])])
                and "lines" not in plan(T.IOS.replace("printer", long), [dict(pick, old=long[:20])]))
    dell = 'interface ethernet 1/g5\ndescription "Old one"\nexit\ninterface ethernet 1/g6\nswitchport mode access\nexit\nip ssh server\n'
    ok &= check("a Dell: quotes read and written, and a port with no settings that the config leaves out",
                plan(dell, [{"port": "1/g5", "old": "Old one", "new": "PC 1"}, {"port": "1/g7", "old": "", "new": "PC2"}], "dell_powerconnect").get("lines")
                == ["interface ethernet 1/g5", 'description "PC 1"', "exit", "interface ethernet 1/g7", "description PC2", "exit"])
    ok &= check("an Aruba port", plan('version 7\ninterface gigabitethernet "0/0/5"\n   description "x y"\n!\n', [{"port": "GE0/0/5", "old": "x y", "new": "z"}],
                                      "aruba_mas").get("lines") == ['interface gigabitethernet "0/0/5"', "description z", "exit"])
    todo = plan(T.IOS, [pick])
    ents = C.entries(T.IOS)
    ok &= check("afterwards it checks the description took, and that nothing else went", "didn't get" in todo["check"](ents, [])
                and "1 other line" in todo["check"](C.entries(T.IOS.replace("printer", "NEW")), [(("line vty 0 4",), "transport input telnet")]))
    return ok


STATUS = """
Port      Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1   desk               connected    20         a-full a-1000 10/100/1000BaseTX
Gi1/0/2   printer            connected    trunk      a-full a-1000 10/100/1000BaseTX
"""
DESCRIPTIONS = """
Interface                      Status         Protocol Description
Gi1/0/1                        up             up       desk
Gi1/0/2                        up             up       printer
"""
CDP = """-------------------------
Device ID: CORE-1.example.edu
Entry address(es):
  IP address: 10.0.0.1
Platform: cisco WS-C9500-48Y4C,  Capabilities: Router Switch IGMP
Interface: GigabitEthernet1/0/2,  Port ID (outgoing port): TenGigabitEthernet1/0/1
Holdtime : 150 sec

"""
MACS = """
          Mac Address Table
-------------------------------------------
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
  20    a4bb.6d12.3401    DYNAMIC     Gi1/0/1
"""


def checked(body):
    """Start a check and wait for it: the job, with its saved report's data."""
    time.sleep(1.1)                                  # reports are saved in folders named to the second
    r = T.post("/api/descriptions/run", dict(T.LOGIN, **body))
    if r.status_code != 200:
        return dict(r.get_json(), status=r.status_code)
    for _ in range(600):
        job = T.get("/api/descriptions/job").get_json()
        if job["state"] != "running":
            if job.get("report_file"):
                job["run"] = Path(job["report_file"]).name
                job["data"] = json.loads((webapp.DESC_DIR / job["run"] / "data.json").read_text(encoding="utf-8"))
            return job
        time.sleep(0.1)
    raise SystemExit("the check never finished")


def web():
    ok = True
    print("\nThrough the web app")
    lab = T.Lab()
    a, b = lab.add("SW-A"), lab.add("SW-B", ripple=None)
    for cli in (a, b):
        cli.outputs.update({"show interfaces status": STATUS, "show interfaces description": DESCRIPTIONS, "show cdp neighbors detail": CDP,
                            "show mac address-table dynamic": MACS})
    lab.save()
    T.F.save_login()
    at_a, at_b = lab.at("SW-A")[0], lab.at("SW-B")[0]
    real_read, real_dhcp = snmpread.read, tracker.read_dhcp
    snmpread.read = lambda switch, creds, settings: snmpread._empty(switch, "No answer.")
    tracker.read_dhcp = lambda servers: ({PC: {"name": "LIB-PC-014", "ip": "10.0.20.14"}}, "")
    settings = webapp.TRACKER.settings()
    webapp.TRACKER.save_settings(dict(settings, dhcp_servers="dhcp1"))
    try:
        ok &= check("one switch is needed for its ports", "Pick one switch." in checked({"kind": "ports", "scope": ""})["problems"])
        job = checked({"kind": "trunks", "scope": "", "read": "snmp"})
        ok &= check("over SNMP only, a switch that doesn't answer is listed and never logged into",
                    job["state"] == "done" and len(job["data"]["failed"]) == 2 and not a.commands, job)
        job = checked({"kind": "trunks", "scope": "", "read": "cli"})
        rows = job["data"]["rows"]
        ok &= check("logged in: each trunk and what it should say", [(r["switch"], r["port"], r["current"], r["suggested"], r["state"]) for r in rows]
                    == [(s, "Gi1/0/2", "printer", "CORE-1 Te1/0/1", "wrong") for s in ("SW-A", "SW-B")], rows)
        ok &= check("checking only looks", not any(c.startswith("conf") for cli in (a, b) for c in cli.commands), a.commands)
        trunks = job["run"]
        job = checked({"kind": "ports", "scope": "s:" + at_a, "read": "cli"})
        ok &= check("one switch's ports, with the DHCP name", [(r["port"], r["suggested"]) for r in job["data"]["rows"]]
                    == [("Gi1/0/1", "LIB-PC-014"), ("Gi1/0/2", "CORE-1 Te1/0/1")], job["data"])
        page = T.get("/descriptions/view/" + trunks).get_data(as_text=True)
        csv = T.get("/descriptions/download/" + trunks).get_data()
        ok &= check("the report's page and CSV", "CORE-1 Te1/0/1" in page and csv.startswith(b"\xef\xbb\xbf") and b"CORE-1 Te1/0/1" in csv)
        ok &= check("it's on the list of reports", T.get("/api/descriptions/runs").get_json()["total"] == 3)

        send, pick = "/api/descriptions/send", {"address": at_a, "port": "Gi1/0/2", "description": "CORE-1 Te1/0/1"}
        body = {"run": trunks, "picks": [pick, dict(pick, address=at_b, description="printer CORE-1 Te1/0/1")]}
        r = T.post("/api/descriptions/preview", dict(T.LOGIN, **body)).get_json()
        ok &= check("the preview shows each line and the old description", r["ok"] and r["switches"][0]["ports"]
                    == [{"port": "Gi1/0/2", "old": "printer", "line": "description CORE-1 Te1/0/1"}], r)
        before = len(a.commands)
        for name, bad in (("without the confirm", {}), ("a port that isn't in the report", {"confirm": True, "picks": [dict(pick, port="Gi1/0/9")]}),
                          ("a line break", {"confirm": True, "picks": [dict(pick, description="x\nshutdown")]}), ("nothing ticked", {"confirm": True, "picks": []}),
                          ("a report that isn't there", {"confirm": True, "run": "../../x"}), ("no password", {"confirm": True, "password": ""})):
            r = T.post(send, dict(T.LOGIN, **dict(body, **bad)))
            ok &= check(f"refused: {name}", r.status_code == 400 and r.get_json()["problems"], r.get_json())
        ok &= check("...and no switch was touched", len(a.commands) == before and "configure terminal" not in a.commands)
        job = T.run(send, dict(body, confirm=True))
        tree = {h: k for h, k in a.tree}
        ok &= check("updated and saved on both, the edited text too", T.states(job) == {"SW-A": "changed", "SW-B": "changed"} and a.saves == b.saves == 1
                    and "description CORE-1 Te1/0/1" in tree["interface GigabitEthernet1/0/2"]
                    and "description printer CORE-1 Te1/0/1" in dict(b.tree)["interface GigabitEthernet1/0/2"], job)
        ok &= check("the rest of the port and the other port are as they were", "switchport access vlan 20" in tree["interface GigabitEthernet1/0/2"]
                    and "description desk" in tree["interface GigabitEthernet1/0/1"], tree)
        job = T.run(send, dict(body, confirm=True, picks=[dict(pick, description="SOMETHING")]))
        ok &= check("the same old report again: the switch isn't touched", T.states(job) == {"SW-A": "problem"} and a.saves == 1
                    and "Check again" in job["by"]["SW-A"]["detail"], job)
        a.refuse["description REFUSED"] = "% Invalid input detected at '^' marker."
        run = checked({"kind": "ports", "scope": "s:" + at_a, "read": "cli"})["run"]
        job = T.run(send, {"run": run, "confirm": True, "picks": [{"address": at_a, "port": "Gi1/0/1", "description": "REFUSED"}]})
        ok &= check("a switch that refuses it: a problem, and not saved", T.states(job) == {"SW-A": "problem"} and a.saves == 1, job)
        webapp.save_switches([r for r in lab.rows if r["name"] != "SW-B"])
        r = T.post(send, dict(T.LOGIN, run=trunks, confirm=True, picks=[dict(pick, address=at_b)]))
        ok &= check("a switch taken off the list can't be changed", r.status_code == 400 and "isn't on your switch list" in str(r.get_json()))
        ok &= check("another site can't use it, and only JSON gets in", T.client.post(send, json={}, headers={"Host": "evil.example"}).status_code == 403
                    and T.client.post(send, data="x", headers=T.HOST).status_code == 415)
        files = "".join(p.read_text(encoding="utf-8") for d in (webapp.DESC_DIR, webapp.CONFIG_DIR) for p in d.rglob("*") if p.is_file())
        ok &= check("no password in anything saved", "sw-pass" not in files and "SW-A" in files)
        ok &= check("a report can be deleted", T.post("/api/saved/delete", {"kind": "descriptions", "name": trunks}).status_code == 200
                    and T.get("/descriptions/view/" + trunks).status_code == 404)
        demos = [T.get("/descriptions/demo" + q).get_data(as_text=True) for q in ("", "?kind=ports")]
        ok &= check("the made-up reports, with nothing to update", all("Made-up switches" in d and 'id="goBtn"' not in d for d in demos))
    finally:
        snmpread.read, tracker.read_dhcp = real_read, real_dhcp
        lab.close()
    return ok


def main():
    ast.parse((T.ROOT / "src/portdesc.py").read_text(encoding="utf-8"), feature_version=(3, 9))
    results = [names(), sending(), web()]
    print("\nALL PASSED" if all(results) else "\nSOME CHECKS FAILED")
    return all(results)


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
