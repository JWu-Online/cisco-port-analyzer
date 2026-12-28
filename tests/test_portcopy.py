"""
Config change's Copy ports tool: port names, what would be sent, and full runs through the web app on pretend switches
whose config really changes.

    python tests/test_portcopy.py
"""

import ast
import os
import subprocess
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("PA_DATA_DIR", tempfile.mkdtemp(prefix="pa-portcopy-test-"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_configchange as T  # noqa: E402  (the pretend switches and helpers)
import configchange as C  # noqa: E402
import portcopy as P  # noqa: E402

check = T.check
CONFIG = """
version 15.2
vlan 20
 name Staff
!
interface GigabitEthernet1/0/1
 description Desk A
 switchport access vlan 30
 switchport mode access
 switchport voice vlan 120
 switchport port-security mac-address sticky 0011.2233.4455
 switchport port-security
 spanning-tree portfast
!
interface GigabitEthernet1/0/2
 description Desk B
 switchport access vlan 20
 switchport mode access
 storm-control broadcast level 5.00
!
interface GigabitEthernet1/0/3
 description Printer
 switchport access vlan 20
 switchport mode access
 storm-control broadcast level 5.00
!
interface GigabitEthernet1/0/4
 switchport access vlan 30
 switchport mode access
 switchport voice vlan 120
 switchport port-security
 spanning-tree portfast
!
interface GigabitEthernet1/0/5
 switchport mode trunk
!
interface GigabitEthernet1/0/6
 channel-group 1 mode active
!
interface GigabitEthernet1/0/7
 no switchport
 ip address 10.9.9.1 255.255.255.0
!
interface GigabitEthernet1/0/8
 shutdown
!
interface Vlan1
 ip address 10.0.1.1 255.255.255.0
!
"""
STATUS = """
Port      Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1   Desk A             connected    30         a-full a-1000 10/100/1000BaseTX
Gi1/0/2   Desk B             connected    20         a-full a-1000 10/100/1000BaseTX
Gi1/0/3   Printer            notconnect   20           auto   auto 10/100/1000BaseTX
Gi1/0/4                      notconnect   30           auto   auto 10/100/1000BaseTX
Gi1/0/5                      connected    trunk      a-full a-1000 10/100/1000BaseTX
Gi1/0/8                      disabled     1            auto   auto 10/100/1000BaseTX
"""
CDP = """-------------------------
Device ID: CORE-1
Entry address(es):
  IP address: 10.0.0.1
Platform: cisco WS-C9500-48Y4C,  Capabilities: Router Switch IGMP
Interface: GigabitEthernet1/0/5,  Port ID (outgoing port): TenGigabitEthernet1/0/1
Holdtime : 150 sec

"""
VLANS = """
VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active
20   Staff                            active    Gi1/0/2
30   Labs                             active
120  Voice                            active
"""


def source(config=CONFIG, port="Gi1/0/1", address="A"):
    ents = C.entries(config)
    header = P.find_port(P.headers(ents), port)[0]
    return {"address": address, "header": header, "lines": P.lines_of(ents, header), "version": P._version(ents),
            "port": port, "uplink": False}


def build(ports, config=CONFIG, src=None, address="A", info=None, desc=False):
    info = info or {"vlans": ["20", "30", "120"], "ports": [
        {"port": "Gi1/0/5", "status": "connected", "neighbors": [{"kind": "network", "name": "CORE-1"}]}]}
    return P.build(src or source(), address, C.entries(config), P.parse_ports(ports)[0], info, desc)


def names():
    ok = True
    print("\nPort names")
    good = {"Gi1/0/5": ["Gi1/0/5"], "gi1/0/5-7, Gi1/0/9": ["gi1/0/5", "gi1/0/6", "gi1/0/7", "Gi1/0/9"],
            "interface range Gi 1/0/5 - 6": ["Gi1/0/5", "Gi1/0/6"], "Gi1/0/5-Gi1/0/6": ["Gi1/0/5", "Gi1/0/6"],
            "Gi1/0/1 Gi1/0/2\nGi1/0/1": ["Gi1/0/1", "Gi1/0/2"], "ethernet g1-g3": ["g1", "g2", "g3"], "1/g5": ["1/g5"]}
    for text, want in good.items():
        ok &= check(repr(text), P.parse_ports(text) == (want, ""), P.parse_ports(text))
    for text in ("", "1/0/5", "Gi1/0/9-5", "Gi1/0/1-Gi2/0/4", "Vlan20", "Po1", "Gi1/0/1-9999", "Gi1/0/x", "reload"):
        ok &= check(f"{text!r} is refused", P.parse_ports(text)[0] == [] and P.parse_ports(text)[1], P.parse_ports(text))
    heads = P.headers(C.entries(CONFIG + "interface GigabitEthernet1/0/10\n shutdown\n"))
    ok &= check("short, long and lower case find the same port; 1/0/1 isn't 1/0/10",
                all(P.find_port(heads, n) == ["interface GigabitEthernet1/0/1"]
                    for n in ("Gi1/0/1", "gi1/0/1", "GigabitEthernet1/0/1", "g1/0/1")))
    ok &= check("VLAN interfaces aren't ports", not any("Vlan" in h for h in heads))
    ok &= check("Dell and Aruba names", P.find_port(["interface ethernet g1"], "g1") and P.find_port(["interface ethernet 1/g5"], "1/g5")
                and P.find_port(['interface gigabitethernet "0/0/5"'], "gi0/0/5"))
    return ok


def rules():
    ok = True
    print("\nWhat would be sent")
    plan = build("Gi1/0/1-9")
    by = {i["port"]: i for i in plan["items"]}
    ok &= check("new settings on, leftovers off, the access VLAN just replaced, its own description kept",
                by["Gi1/0/2"]["send"] == ["no storm-control broadcast level 5.00", "switchport access vlan 30", "switchport voice vlan 120",
                                          "switchport port-security", "spanning-tree portfast"]
                and "description Desk B" in by["Gi1/0/2"]["final"], by["Gi1/0/2"])
    ok &= check("the learned MAC address isn't copied", "sticky" not in str(P.to_send(plan)))
    ok &= check("a port that's right already gets nothing", by["Gi1/0/4"]["send"] == [])
    why = {s["port"]: s["why"] for s in plan["skipped"]}
    ok &= check("left alone: the source, an uplink, a port-channel, a routed port, one that isn't there",
                why == {"Gi1/0/1": "is the source", "Gi1/0/5": "goes to another switch or router (CORE-1)",
                        "Gi1/0/6": "is in a port-channel", "Gi1/0/7": "is a routed port", "Gi1/0/9": "isn't on this switch"}, why)
    ok &= check("turning on a port that's shut down is pointed out", any("turns on Gi1/0/8" in n for n in plan["notes"]), plan["notes"])
    ok &= check("the same port on another switch isn't the source", build("Gi1/0/1", address="B")["skipped"] == [])
    ok &= check("each port in its own section", P.to_send(build("Gi1/0/3"))[0] == "interface GigabitEthernet1/0/3"
                and P.to_send(build("Gi1/0/3"))[-1] == "exit")
    ok &= check("the description when asked", "description Desk A" in build("Gi1/0/2", desc=True)["items"][0]["send"])
    back = build("Gi1/0/1", src=source(port="Gi1/0/2"))["items"][0]["send"]
    ok &= check("no port security on the source: it goes, learned MACs too, before the settings above it",
                back[:3] == ["no spanning-tree portfast", "no switchport port-security",
                             "no switchport port-security mac-address sticky 0011.2233.4455"], back)
    down = build("Gi1/0/2", src=source(port="Gi1/0/8"))
    ok &= check("a shut down source is pointed out", any("turns off Gi1/0/2" in n for n in down["notes"]), down["notes"])
    nov = build("Gi1/0/2", info={"vlans": ["20"], "ports": []})
    ok &= check("missing VLANs are pointed out", [n[:9] for n in nov["notes"]][:2] == ["VLAN 30 i", "VLAN 120 "], nov["notes"])
    ok &= check("no VLAN list to check: says so", any("couldn't read" in n for n in build("Gi1/0/2", info={"vlans": [], "ports": []})["notes"]))

    trunk = "version 15.2\ninterface GigabitEthernet1/0/1\n switchport trunk allowed vlan 1-9\n switchport trunk allowed vlan add 20\n switchport mode trunk\n"
    send = build("Gi1/0/2", src=source(trunk))["items"][0]["send"]
    ok &= check("a trunk's VLAN list goes whole and in order", [t for t in send if "allowed" in t]
                == ["switchport trunk allowed vlan 1-9", "switchport trunk allowed vlan add 20"], send)
    part = trunk + "interface GigabitEthernet1/0/2\n switchport trunk allowed vlan 1-9\n switchport mode trunk\n"
    ok &= check("...also when only part of it differs", build("Gi1/0/2", part, source(trunk))["items"][0]["send"]
                == ["switchport trunk allowed vlan 1-9", "switchport trunk allowed vlan add 20"])
    none = trunk.replace(" switchport trunk allowed vlan 1-9\n switchport trunk allowed vlan add 20\n", "")
    ok &= check("...and none on the source takes the list off", build("Gi1/0/2", part, source(none))["items"][0]["send"]
                == ["no switchport trunk allowed vlan"])

    old = "version 15.2\ninterface GigabitEthernet1/0/1\n switchport mode access\n mls qos trust cos\n srr-queue bandwidth share 1 30 35 5\n ip access-group GUESTS in\n"
    new = "version 17.9\ninterface GigabitEthernet1/0/2\n switchport mode access\n"
    p = build("Gi1/0/2", new, source(old))
    ok &= check("2960 to 9300: old QoS lines are left out, and listed", p["items"][0]["send"] == ["ip access-group GUESTS in"]
                and any("mls qos trust cos; srr-queue" in n for n in p["notes"]), p)
    ok &= check("an access list the switch doesn't have is pointed out", any("GUESTS isn't on this switch" in n for n in p["notes"]))
    ok &= check("2960 to 2960 keeps them", "mls qos trust cos" in build("Gi1/0/2", new.replace("17.9", "15.2"), source(old))["items"][0]["send"])
    ok &= check("'portfast' and 'portfast edge' are the same setting", P.port_change(["spanning-tree portfast edge"],
                                                                                    ["spanning-tree portfast"], False)[0] == [])
    dell = "interface gigabitethernet1/0/1\nswitchport mode trunk\nexit\nip ssh server\n"
    src = {"address": "A", "header": "interface gigabitethernet1/0/1", "lines": ["switchport mode trunk"], "version": 0}
    d = P.build(src, "A", C.entries(dell, "dell_powerconnect"), ["gi1/0/2"], {"vlans": ["1"], "ports": [
        {"port": "gi1/0/2", "status": "connected", "neighbors": []}]}, False)
    ok &= check("a port with no settings that the config leaves out is still found", P.to_send(d)
                == ["interface gigabitethernet1/0/2", "switchport mode trunk", "exit"], d)
    ok &= check("what a switch says that is or isn't a refusal", C.refused("Command rejected: Gi1/0/2 is dynamic")
                and not C.refused("% Access VLAN does not exist. Creating vlan 30") and not C.refused("% Voice VLAN does not exist. Creating vlan 9")
                and C.refused("% Invalid input"))
    return ok


def outputs(cli, cdp=CDP):
    cli.outputs.update({"show interfaces status": STATUS, "show cdp neighbors detail": cdp, "show vlan brief": VLANS})
    return cli


def runs(part):
    ok = True
    lab = T.Lab()
    a, b = outputs(lab.add("SW-A", CONFIG)), outputs(lab.add("SW-B", CONFIG))
    c = outputs(lab.add("SW-C", CONFIG, ripple={"no storm-control broadcast level 5.00": "description Printer"}))
    dell = lab.add("DELL", "vlan database\nexit\nip ssh server\n", vendor="dell_powerconnect")
    lab.add("WRONGPW", CONFIG, password="another-password")
    lab.save()
    look, copy = "/api/config/ports-look", "/api/config/ports-copy"
    ask = {"source": lab.at("SW-A")[0], "port": "Gi1/0/1", "ports": "Gi1/0/2-5"}
    try:
        if part == "copy":
            print("\nLook, then copy")
            ok &= check("copying needs a look first", T.post(copy, dict(T.LOGIN, addresses=lab.at("SW-A"), confirm=True)).status_code == 409)
            job = T.run(look, dict(ask, addresses=lab.at("SW-A", "SW-B", "DELL")))
            ok &= check("what would change on each switch", T.states(job) == {"SW-A": "ready", "SW-B": "ready", "DELL": "othertype"}
                        and [p["port"] for p in job["by"]["SW-A"]["ports"]] == ["Gi1/0/2", "Gi1/0/3"]
                        and job["by"]["SW-A"]["right"] == ["Gi1/0/4"]
                        and job["by"]["SW-A"]["skipped"][0]["why"].startswith("goes to another switch"), job.get("by") or job)
            ok &= check("ports in use are pointed out", any("In use now" in n and "Gi1/0/2" in n for n in job["by"]["SW-A"]["notes"]))
            ok &= check("nothing in memory is sent to the page", not any(k.startswith("_") for r in job["results"] for k in r))
            ok &= check("looking changed nothing", not any("configure terminal" in s.commands for s in (a, b, dell)) and not dell.commands)
            r = T.post(copy, dict(T.LOGIN, addresses=lab.at("SW-A")))
            ok &= check("it needs the confirm", r.status_code == 400 and "configure terminal" not in a.commands)
            r = T.post(copy, dict(T.LOGIN, addresses=lab.at("DELL"), confirm=True))
            ok &= check("only switches with something to change", r.status_code == 400)
            job = T.run(copy, {"addresses": lab.at("SW-A", "SW-B"), "confirm": True})
            ok &= check("copied and saved, on the same switch and another", T.states(job) == {"SW-A": "changed", "SW-B": "changed"}
                        and a.saves == b.saves == 1, [(r["name"], r["state"], r["detail"], r.get("sent")) for r in job.get("results", [])] or job)
            tree = dict((h, k) for h, k in b.tree)
            want = {"switchport access vlan 30", "switchport mode access", "switchport voice vlan 120", "switchport port-security",
                    "spanning-tree portfast"}
            ok &= check("the ports are like the source, with their own descriptions",
                        set(tree["interface GigabitEthernet1/0/2"]) == want | {"description Desk B"}
                        and set(tree["interface GigabitEthernet1/0/3"]) == want | {"description Printer"}, tree)
            ok &= check("the uplink and the rest are as they were", tree["interface GigabitEthernet1/0/5"] == ["switchport mode trunk"]
                        and tree["interface GigabitEthernet1/0/8"] == ["shutdown"])
            job = T.run(look, dict(ask, addresses=lab.at("SW-B")))
            ok &= check("again: already like that", T.states(job) == {"SW-B": "nochange"}, job)
        if part == "changed":
            print("\nWhen something isn't right")
            T.run(look, dict(ask, addresses=lab.at("SW-B", "SW-C")))
            for line in ("configure terminal", "interface GigabitEthernet1/0/2", "switchport access vlan 99", "end"):
                b.handle(line)
            b.commands.clear()
            job = T.run(copy, {"addresses": lab.at("SW-B"), "confirm": True})
            ok &= check("changed since the look: nothing is sent", T.states(job) == {"SW-B": "problem"}
                        and "Look again" in job["by"]["SW-B"]["detail"] and "configure terminal" not in b.commands, job)
            T.run(look, dict(ask, addresses=lab.at("SW-C")))
            job = T.run(copy, {"addresses": lab.at("SW-C"), "confirm": True})
            ok &= check("a port that didn't end up right is a problem, and not saved", T.states(job) == {"SW-C": "problem"}
                        and "Gi1/0/3 didn't end up like the source" in job["by"]["SW-C"]["detail"] and not c.saves, job)
        if part == "refused":
            print("\nWhat it won't do")
            for port, why in (("Gi1/0/6", "port-channel"), ("Gi1/0/7", "routed port"), ("Gi1/0/44", "isn't in the config")):
                job = T.run(look, dict(ask, port=port, addresses=lab.at("SW-B")))
                ok &= check(f"source {port}: {why}", job["state"] == "failed" and why in job["lines"][-1]["msg"], job)
            n = len(b.commands)
            job = T.run(look, dict(ask, source=lab.at("WRONGPW")[0], addresses=lab.at("SW-B")))
            ok &= check("the source can't be read: no other switch is tried", job["state"] == "failed" and len(b.commands) == n, job)
            b.outputs["show cdp neighbors detail"] = ""
            job = T.run(look, dict(ask, ports="Gi1/0/2,Gi1/0/5", addresses=lab.at("SW-B")))
            said = " ".join(job["by"]["SW-B"]["notes"])
            ok &= check("no CDP or LLDP: it says it can't tell uplinks, and names the trunk", "can't tell which ones are uplinks" in said
                        and "Gi1/0/5 is a trunk in use" in said, said)
            bad = T.post(look, dict(T.LOGIN, port="Gi1/0/1-2", ports="nope", addresses=[])).get_json()
            ok &= check("what's missing is listed", len(bad["problems"]) == 4, bad)
            ok &= check("another site can't use it", T.client.post(copy, json={}, headers={"Host": "evil.example"}).status_code == 403)
            ok &= check("no password in the saved runs", "sw-pass" not in T.saved_text())
    finally:
        lab.close()
    return ok


def main():
    if len(sys.argv) > 1:                            # one part, started below
        return runs(sys.argv[1])
    children = [subprocess.Popen([sys.executable, "-X", "utf8", __file__, part], stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                 env=dict(os.environ, PA_DATA_DIR=tempfile.mkdtemp(prefix=f"pa-portcopy-{part}-")))
                for part in ("copy", "changed", "refused")]       # each with its own data folder
    ast.parse((T.ROOT / "src/portcopy.py").read_text(encoding="utf-8"), feature_version=(3, 9))
    results = [names(), rules()]
    for child in children:
        print(child.communicate()[0], end="")
        results.append(child.returncode == 0)
    print("\nALL PASSED" if all(results) else "\nSOME CHECKS FAILED")
    return all(results)


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
