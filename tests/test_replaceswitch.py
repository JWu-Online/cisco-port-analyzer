"""
Replace a switch: matching the ports, the 9300's new config, the text file, what stops it, and the steps through the web
app with a pretend 2960 and a pretend 9300.

    python tests/test_replaceswitch.py
"""

import ast
import os
import subprocess
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("PA_DATA_DIR", tempfile.mkdtemp(prefix="pa-replace-test-"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_configchange as T  # noqa: E402  (the web client and helpers)
import moveswitch as M  # noqa: E402
import replaceswitch as R  # noqa: E402
from mock_switch import MoveCLI, TelnetSwitch  # noqa: E402

check, webapp = T.check, T.webapp
SECRETS = ("OldS3cret", "NewS3cret", "0822455D0A16", "$1$abcd$EfGh", "$9$new$Hash")


def config(name, ports, top="", bottom="", version="15.2", vtp=True):
    """ports: [(name, [lines])]."""
    out = [f"version {version}", "service password-encryption", f"hostname {name}"] + (["vtp domain CORP", "vtp mode transparent"] if vtp else []) + top.strip("\n").split("\n")
    for port, lines in ports:
        out += [f"interface {port}"] + [f" {t}" for t in lines] + ["!"]
    return "\n".join([ln for ln in out if ln] + bottom.strip("\n").split("\n") + ["end"]) + "\n"


DESK = ["switchport access vlan 20", "switchport mode access", "switchport voice vlan 120", "srr-queue bandwidth share 10 10 60 20", "mls qos trust cos",
        "spanning-tree portfast edge"]
OLD_PORTS = [("FastEthernet0", ["no ip address"])] + [(f"GigabitEthernet1/0/{n}", DESK) for n in range(1, 47)] + [
    ("GigabitEthernet1/0/47", ["description camera", "switchport access vlan 30", "switchport mode access", "switchport port-security mac-address sticky",
                               "switchport port-security mac-address sticky 0011.2233.4455", "ip access-group CAMS in"]),
    ("GigabitEthernet1/0/48", ["shutdown"]),
    ("GigabitEthernet1/0/49", ["description uplink", "switchport trunk encapsulation dot1q", "switchport trunk native vlan 99",
                               "switchport trunk allowed vlan 20,30,99,120", "switchport mode trunk", "speed nonegotiate"]),
    ("GigabitEthernet1/0/50", []), ("GigabitEthernet1/0/51", []), ("GigabitEthernet1/0/52", ["description spare uplink", "switchport mode trunk"]),
    ("Vlan1", ["no ip address", "shutdown"]), ("Vlan99", ["description mgmt", "ip address 127.0.0.1 255.255.255.0", "no ip route-cache"])]
OLD = config("OLD-2960", OLD_PORTS, "enable secret 5 $1$abcd$EfGh\nusername netops privilege 15 password 7 0822455D0A16\nmls qos",
             "ip default-gateway 127.0.0.254\nip access-list standard SNMP-Access\n permit 10.0.5.0 0.0.0.255\nip access-list extended CAMS\n permit ip any any\n"
             "snmp-server community OldS3cret RO SNMP-Access\nsnmp-server location Room 5\nntp server 10.0.0.1\nline vty 0 15\n login local", vtp=False)
NEW_PORTS = [("GigabitEthernet0/0", ["vrf forwarding Mgmt-vrf", "no ip address"])] + [(f"GigabitEthernet1/0/{n}", ["switchport access vlan 7"] if n == 3 else []) for n in range(1, 49)] + [
    (f"GigabitEthernet1/1/{n}", []) for n in range(1, 5)] + [(f"TenGigabitEthernet1/1/{n}", []) for n in range(1, 9)] + [
    (f"FortyGigabitEthernet1/1/{n}", []) for n in (1, 2)] + [(f"TwentyFiveGigE1/1/{n}", []) for n in (1, 2)] + [
    ("AppGigabitEthernet1/0/1", []), ("Vlan1", ["ip address 127.0.0.1 255.255.255.0"])]
NEW = config("NEW-9300", NEW_PORTS, "enable secret 9 $9$new$Hash\nvlan 7\n name Parking\n!\nvlan 20\n name Wrong\n!",
             "ip default-gateway 127.0.0.250\nip access-list standard SNMP-Access\n permit 10.0.5.0 0.0.0.255\nsnmp-server community NewS3cret RO SNMP-Access\n"
             "snmp-server trap-source Vlan1\nntp server 10.0.0.1\nline vty 0 15\n login local", version="17.9")


def status(ports):
    return "Port      Name               Status       Vlan       Duplex  Speed Type\n" + "".join(
        f"{p:<9} {'':<18} {s:<12} {v:<10} a-full a-1000 10/100/1000BaseTX\n" for p, s, v in ports)


OLD_STATUS = status([(f"Gi1/0/{n}", "connected" if n < 4 else "notconnect", "20") for n in range(1, 47)] + [("Gi1/0/47", "connected", "30"), ("Gi1/0/48", "disabled", "1"),
                    ("Gi1/0/49", "connected", "trunk"), ("Gi1/0/50", "notconnect", "1"), ("Gi1/0/51", "notconnect", "1"), ("Gi1/0/52", "notconnect", "1")])
NEW_STATUS = status([(f"Gi1/0/{n}", "notconnect", "1") for n in range(1, 49)] + [(f"Te1/1/{n}", "notconnect", "1") for n in range(1, 9)])
CDP = ("-------------------------\nDevice ID: DIST-1\nEntry address(es):\n  IP address: 10.0.0.9\nPlatform: cisco WS-C3850-24T,  Capabilities: Router Switch IGMP\n"
       "Interface: GigabitEthernet1/0/49,  Port ID (outgoing port): TenGigabitEthernet1/1/4\n")
VLANS = "1    default                          active\n20   Staff                            active\n30   Cams                             active\n99   Mgmt                             active\n120  VLAN0120                         active\n1002 fddi-default act/unsup\n"


def outputs(model, vtp, ports, vlans, cdp=""):
    return {"show vtp status": f"VTP Operating Mode              : {vtp}\nVTP Domain Name                 : CORP\n", "show vlan brief": vlans,
            "show version": f"cisco {model} (X) processor\nConfiguration register is 0x102\n", "dir flash:": "1000000000 bytes total (900000000 bytes free)\n",
            "show interfaces status": ports, "show interfaces description": "", "show cdp neighbors detail": cdp, "show lldp neighbors detail": ""}


OLD_OUT = outputs("WS-C2960X-48FPS-L", "Server", OLD_STATUS, VLANS, CDP)               # VTP server: its VLANs aren't in its config
NEW_OUT = outputs("C9300-48P", "Transparent", NEW_STATUS, "1    default active\n7    Parking active\n20   Wrong active\n")


def facts(text, out, address="127.0.0.1:23", tcl=True):
    return M.facts_from({"address": address, "type": "cisco_ios", "protocol": "telnet", "name": "X"}, text, text,
                        {k: out[c] for k, c in M.COMMANDS.items()}, tcl)


FORM = {"ip": "127.0.0.1", "mask": "255.255.255.0", "gateway": "127.0.0.254", "hostname": "OLD-2960", "location": "Room 5", "building": "B", "uplink": "Gi1/0/49", "drop_sticky": True}


def form(**changes):
    got, bad = M.clean_form(dict(FORM, vlans=[], management_vlan="99", **changes))
    assert not bad, bad
    return got


def plan(old, new, change=None, frm=None, target=None):
    rows, _ports = R.rows_for(old, new, target)
    asked = [{"old": r["old"], "new": (change or {}).get(r["old"], r["new"])} for r in rows]
    news = R._ports(new["_text"]) if new else R.guess_ports(R.clean_target(target))
    ports, bad = R.clean_map(asked, old, news)
    assert not bad, bad
    return R.build(old, new, frm or form(), ports)


def matching():
    ok = True
    print("\nMatching the ports")
    ok &= check("port names", [R.port_parts(p) for p in ("GigabitEthernet1/0/5", "Fa0/12", "TwentyFiveGigE1/1/2", "Twe1/1/2", "TwoGigabitEthernet2/0/1", "Gi0/0", "FastEthernet0")]
                == [("gi", 1, 0, 5), ("fa", 1, 0, 12), ("twe", 1, 1, 2), ("twe", 1, 1, 2), ("tw", 2, 0, 1), None, None])
    ok &= check("short and full names", [R.short(f"interface {n}") for n in ("TwentyFiveGigE1/1/1", "FiveGigabitEthernet1/0/3", "GigabitEthernet0/1")] == ["Twe1/1/1", "Fi1/0/3", "Gi0/1"]
                and [R.full(n) for n in ("te1/1/1", "TenGigabitEthernet1/1/1", "Gi0/0", "Po1", "x1/0/1")] == ["TenGigabitEthernet1/1/1"] * 2 + ["", "", ""])
    old, new = facts(OLD, OLD_OUT), facts(NEW, NEW_OUT)
    rows, ports = R.rows_for(old, new)
    to = {r["old"]: r["new"] for r in rows}
    ok &= check("48 ports keep their number", all(to[f"Gi1/0/{n}"] == f"Gi1/0/{n}" for n in range(1, 49)), to)
    ok &= check("the 4 uplinks go to the module the 9300 really has", [to[f"Gi1/0/{n}"] for n in range(49, 53)] == [f"Te1/1/{n}" for n in range(1, 5)]
                and [r["old"] for r in rows if r["uplink"]] == [f"Gi1/0/{n}" for n in range(49, 53)], to)
    ok &= check("a management port isn't one of them", len(rows) == 52 and "Gi0/0" not in ports and not any("App" in p for p in ports))
    fast = config("F", [(f"FastEthernet0/{n}", []) for n in range(1, 25)] + [("GigabitEthernet0/1", []), ("GigabitEthernet0/2", ["switchport mode trunk"])])
    out = dict(OLD_OUT, **{"show interfaces status": status([("Gi0/1", "notconnect", "1"), ("Gi0/2", "connected", "trunk")]), "show cdp neighbors detail": ""})
    rows, _ports = R.rows_for(facts(fast, out), None, {"model": "uxm", "size": "24", "uplinks": "twe"})
    to = {r["old"]: r["new"] for r in rows}
    ok &= check("a 24-port Fa switch, on a 9300 the app can't read: the uplink in use comes first", to["Fa0/1"] == "Tw1/0/1" and to["Fa0/24"] == "Tw1/0/24"
                and to["Gi0/2"] == "Twe1/1/1" and to["Gi0/1"] == "Twe1/1/2", to)
    stack = config("S", [(f"GigabitEthernet{m}/0/{n}", DESK) for m in (1, 2) for n in range(1, 29)])
    rows, _ports = R.rows_for(facts(stack, OLD_OUT), None, {"size": "24"})
    to = {r["old"]: r["new"] for r in rows}
    ok &= check("a stack of two", to["Gi2/0/24"] == "Gi2/0/24" and to["Gi2/0/25"] == "Te2/1/1" and to["Gi1/0/25"] == "Te1/1/1", to)
    rows, _ports = R.rows_for(facts(stack, OLD_OUT), new)
    ok &= check("...on one 9300: the second one's ports have no place", {r["new"] for r in rows if r["old"].startswith("Gi2/")} == {""})
    for asked, words in (([{"old": "Gi1/0/1", "new": "Gi1/0/2"}, {"old": "Gi1/0/2", "new": "gi1/0/2"}], "both go to"), ([{"old": "Gi1/0/1", "new": "Gi3/0/2"}], "isn't a port on the 9300"),
                         ([{"old": "Gi1/0/1", "new": "x\ny"}], "isn't a port on the 9300"), ([], "at least one"), ("x", "at least one")):
        _got, bad = R.clean_map(asked, old, R._ports(NEW))
        ok &= check(f"typed {str(asked)[:60]}", any(words in b for b in bad), bad)
    return ok


def planning():
    ok = True
    print("\nThe 9300's new config")
    old, new = facts(OLD, OLD_OUT), facts(NEW, NEW_OUT)
    p = plan(old, new)
    lines = "\n".join(p["lines"])
    ok &= check("nothing in the way", p["stops"] == [], p["stops"])
    for want in ("hostname OLD-2960", "vlan 20\n name Staff", "vlan 30\n name Cams", "vlan 120\n", "vlan 7\n name Parking", "interface Vlan99\n description mgmt\n ip address 127.0.0.1 255.255.255.0",
                 "interface Vlan1\n no ip address\n shutdown", "ip default-gateway 127.0.0.254", "ip route 0.0.0.0 0.0.0.0 127.0.0.254", "snmp-server location Room 5",
                 "interface GigabitEthernet1/0/3\n switchport access vlan 20\n switchport mode access\n switchport voice vlan 120\n spanning-tree portfast\n",
                 "interface TenGigabitEthernet1/1/1\n description uplink\n switchport trunk native vlan 99\n switchport trunk allowed vlan 20,30,99,120\n switchport mode trunk\n",
                 "enable secret 9 $9$new$Hash", "snmp-server community NewS3cret RO SNMP-Access", "interface GigabitEthernet0/0\n vrf forwarding Mgmt-vrf"):
        ok &= check(f"has {want.splitlines()[0]!r}", want in lines, lines)
    ok &= check("nothing of the old switch's logins, SNMP or QoS", not any(x in lines for x in ("OldS3cret", "0822455", "EfGh", "srr-queue", "mls", "encapsulation", "0011.2233", "name Wrong", "127.0.0.250")))
    ok &= check("each section once, and it still ends right", len(R._ports(lines)) == len(set(R._ports(lines))) == len(R._ports(NEW)) and p["lines"][-1] == "end" and lines.count("\ninterface Vlan99") == 1)
    ok &= check("what's shown has no password", not any(s in str({k: v for k, v in p.items() if k != "lines"}) for s in SECRETS))
    hand = {m["what"]: m for m in p["manual"]}
    ok &= check("by hand: old port settings, once each with their ports", [e["line"] for e in hand["Old settings a 9300 doesn't have"]["lines"]] ==
                ["srr-queue bandwidth share 10 10 60 20", "mls qos trust cos", "switchport trunk encapsulation dot1q"] and "and 40 more" in hand["Old settings a 9300 doesn't have"]["lines"][0]["section"], hand)
    ok &= check("...uplink speed, learned addresses, the 9300's lines on its temporary VLAN", "Speed and duplex on the uplinks" in hand and "Port security's learned addresses, left out" in hand
                and hand["The 9300's own lines that use its temporary VLAN"]["lines"][0]["line"] == "snmp-server trap-source Vlan1", list(hand))
    ok &= check("...an access list the camera port needs", any("access list CAMS" in k for k in hand) and any("CAMS" in w and "Gi1/0/47" in w for w in p["warnings"]), p["warnings"])
    rest = [e["line"] for e in hand["Other settings of the old switch, not copied"]["lines"]]
    ok &= check("...everything else the 9300 doesn't have, and nothing it does", "ip access-list extended CAMS" in rest and "mls qos" in rest and any("OldS3cret" not in t and "community" in t for t in rest)
                and not any("ntp server" in t or "SNMP-Access" == t.split()[-1] and "list" in t or "Vlan" in t or "hostname" in t for t in rest), rest)
    out = plan(old, new, {"Gi1/0/47": "", "Gi1/0/48": ""})
    ok &= check("a port left out is listed with its settings; an empty one isn't", "1 port of the old switch has settings but no port on the 9300: Gi1/0/47" in str(out["warnings"]), out["warnings"])
    po = OLD.replace("interface GigabitEthernet1/0/49\n", "interface Port-channel5\n switchport mode trunk\n!\ninterface GigabitEthernet1/0/49\n channel-group 5 mode active\n")
    got = "\n".join(plan(facts(po, OLD_OUT), new)["lines"])
    ok &= check("a port-channel comes along", "interface Port-channel5\n switchport mode trunk\n" in got and " channel-group 5 mode active\n" in got)

    print("\nThe text file")
    p = plan(old, None)
    text = "\n".join(p["text"])
    ok &= check("only what's copied, with no password", not any(s in text for s in SECRETS) and text.startswith("hostname OLD-2960\nvlan 20\n name Staff\n") and text.endswith("\nend")
                and "interface TenGigabitEthernet1/1/1\n description uplink" in text and " no shutdown" in text and "username" not in text and not p["stops"], (p["stops"], text[:300]))
    ok &= check("...asks to check what it can't see", "so the 9300 has to have it" in str(p["warnings"]), p["warnings"])
    hidden = plan(facts(OLD.replace("description camera", "description camera password hunter22"), OLD_OUT), None)
    ok &= check("a password in a port's line isn't copied", "hunter22" not in str(hidden) and "Port lines with a password in them" in str(hidden["manual"]), hidden["manual"][:1])

    print("\nWhat stops it")

    def stop(label, words, o=old, n=new, frm=None, change=None):
        got = plan(o, n, change, frm)["stops"]
        return check(label, any(words in s for s in got), got)
    ok &= stop("the 9300 isn't VTP transparent", "VTP mode is server", n=facts(NEW, dict(NEW_OUT, **{"show vtp status": OLD_OUT["show vtp status"]})))
    ok &= stop("it's not a 9300", "not a Catalyst 9300", n=facts(NEW, dict(NEW_OUT, **{"show version": OLD_OUT["show version"]})))
    ok &= stop("it's in use", "ports are in use on the new switch", n=facts(NEW, dict(NEW_OUT, **{"show interfaces status": status([(f"Gi1/0/{n}", "connected", "1") for n in range(1, 9)])})))
    ok &= stop("the 9300's address is from DHCP", "9300's own", n=facts(NEW.replace("ip address 127.0.0.1 255.255.255.0", "ip address dhcp"), NEW_OUT))
    ok &= stop("no tclsh", "no tclsh", n=facts(NEW, NEW_OUT, tcl=False))
    ok &= stop("the uplink isn't matched", "match it to a port", change={"Gi1/0/49": ""})
    ok &= stop("the uplink doesn't carry the management VLAN", "doesn't allow the management VLAN 99", o=facts(OLD.replace("20,30,99,120", "20,30"), OLD_OUT))
    ok &= stop("the old address isn't on a VLAN", "not on a VLAN", o=facts(OLD.replace("interface Vlan99", "interface FastEthernet1"), OLD_OUT))
    poe = plan(old, facts(NEW, dict(NEW_OUT, **{"show version": NEW_OUT["show version"].replace("48P", "48T")})))
    ok &= check("warns that a 9300 without PoE can't power phones", any("no power over its ports" in w for w in poe["warnings"]), poe["warnings"])
    return ok


class Pretend:
    def __init__(self, name, text, out, **kw):
        self.cli = MoveCLI(name, text, out, **kw)
        self.server = TelnetSwitch(self.cli, "netops", "sw-pass")
        self.row = {"address": f"127.0.0.1:{self.server.port}", "type": "cisco_ios", "protocol": "telnet", "building": "B", "location": "", "name": name}


def through_the_app():
    ok = True
    print("\nThrough the app")
    old, new = Pretend("OLD-2960", OLD, OLD_OUT), Pretend("NEW-9300", NEW, NEW_OUT)
    dell = {"address": "10.0.0.8", "type": "dell_powerconnect", "protocol": "telnet", "building": "", "location": "", "name": "DELL"}
    webapp.save_switches([old.row, new.row, dell])
    M.answers = lambda ip: ip == "127.0.0.77"
    a, b = old.row["address"], new.row["address"]
    ok &= check("a Dell, and the same switch twice, are refused", "Catalyst" in str(T.post("/api/replace/read", dict(T.LOGIN, address="10.0.0.8")).get_json())
                and "same one" in str(T.post("/api/replace/read", dict(T.LOGIN, address=a, new=a)).get_json()))
    ok &= check("nothing before reading", T.post("/api/replace/review", {"address": a, "form": FORM}).status_code == 400 and T.post("/api/replace/ports", {"address": a}).status_code == 400)
    job = T.run("/api/replace/read", {"address": a, "new": b})
    ok &= check("read both", T.states(job) == {"OLD-2960": "ran", "NEW-9300": "ran"} and not any(x in str(job) for x in SECRETS), job)
    r = T.post("/api/replace/ports", {"address": a, "new": b}).get_json()
    asked = {"address": a, "new": b, "form": dict(FORM, ports=[{"old": p["old"], "new": p["new"]} for p in r["rows"]])}
    ok &= check("other switches than the ones read are refused", T.post("/api/replace/review", dict(asked, new="")).status_code == 400)
    r = T.post("/api/replace/review", asked).get_json()
    ok &= check("review", r["ok"] and r["prepare"] and not r["stops"] and "hostname OLD-2960" in r["text"] and not any(x in str(r) for x in SECRETS), r.get("stops") or r.get("problems"))
    r = T.post("/api/replace/review", dict(asked, form=dict(asked["form"], ip="127.0.0.77"))).get_json()
    ok &= check("another address that something answers at is stopped", "already answers" in str(r["stops"]), r["stops"])
    ok &= check("prepare needs confirm", T.post("/api/replace/prepare", dict(T.LOGIN, **asked)).status_code == 400 and new.cli.startup == NEW)
    job = T.run("/api/replace/prepare", dict(asked, confirm=True))
    ok &= check("prepared, only the 9300's startup config", T.states(job) == {"NEW-9300": "prepared"} and "hostname OLD-2960" in new.cli.startup and new.cli.running == NEW
                and old.cli.startup == old.cli.running == OLD and not new.cli.flash, job)
    run = {"run": T.get("/api/replace/runs").get_json()["runs"][0]["run"]}
    saved = "\n".join(p.read_text(encoding="utf-8") for p in webapp.DATA_DIR.rglob("*") if p.is_file())
    ok &= check("nothing saved on the PC has a password", not any(x in saved for x in SECRETS + ("sw-pass",)))
    ok &= check("pages that can save warn about it, and Move a switch doesn't list it", [w["old_name"] for w in T.get("/api/move/runs").get_json()["waiting"]] == ["NEW-9300"]
                and T.get("/api/move/runs").get_json()["runs"] == [])
    page = T.get(f"/replace/report/{run['run']}").get_data(as_text=True)
    ok &= check("the report: the label, the cables, what's by hand", 'id="label"' in page and "<strong>Te1/1/1</strong>" in page and "srr-queue" in page and "CAMS" in page and not any(x in page for x in SECRETS), page[:500])
    ok &= check("no text file for this one, and no made-up one", T.get(f"/replace/config/{run['run']}").status_code == 404 and T.get("/replace/config/..").status_code == 404
                and T.get("/replace/report/20200101-000000").status_code == 404)
    ok &= check("still ready?", T.states(T.run("/api/replace/ready", run)) == {"NEW-9300": "ran"})
    ok &= check("undo needs confirm", T.post("/api/replace/undo", dict(T.LOGIN, **run)).status_code == 400 and new.cli.saves == 0)
    folder, move = M.load_move(webapp.REPLACE_DIR, run["run"])
    ok &= check("undo", T.states(T.run("/api/replace/undo", dict(run, confirm=True))) == {"NEW-9300": "undone"} and new.cli.startup == NEW)
    M.write_move(folder, move)

    # the swap: the 9300 starts with the prepared config, and one cable is in the wrong port
    new.cli.running = "\n".join(plan(facts(OLD, OLD_OUT), facts(NEW, NEW_OUT))["lines"]) + "\n"
    new.cli.hostname, new.cli.ping_ok = "OLD-2960", {"127.0.0.254"}
    new.cli.outputs = dict(NEW_OUT, **{"show vlan brief": VLANS + "7    Parking active\n", "show interfaces status": status(
        [("Gi1/0/1", "connected", "20"), ("Gi1/0/2", "connected", "20"), ("Gi1/0/3", "notconnect", "20"), ("Gi1/0/47", "connected", "30"), ("Te1/1/1", "connected", "trunk")])})
    job = T.run("/api/replace/check", run)
    ok &= check("after the swap: all good, and it names the port that went dark", T.states(job) == {"OLD-2960": "ran"} and all(c["ok"] for c in job["results"][0]["checks"])
                and "1 port was in use" in str(job["results"][0]["notes"]) and "Gi1/0/3 (was Gi1/0/3)" in str(job["results"][0]["notes"]), job)
    ok &= check("...no line is missing", "None.</strong> Every line" in T.get(f"/replace/report/{run['run']}").get_data(as_text=True))
    ok &= check("...and the label is gone", T.get("/api/move/runs").get_json()["waiting"] == [])
    ok &= check("the switch list: the old one's row is the 9300 now", T.post("/api/replace/list", run).get_json()["ok"] and [s["name"] for s in webapp.load_switches()] == ["OLD-2960", "DELL"]
                and webapp.load_switches()[0]["address"] == b, webapp.load_switches())

    webapp.save_switches([old.row, new.row, dell])
    job = T.run("/api/replace/read", {"address": a})
    target = {"model": "gi", "size": "48", "uplinks": "te"}
    r = T.post("/api/replace/ports", {"address": a, "target": target}).get_json()
    asked = {"address": a, "target": target, "protocol": "ssh", "form": dict(FORM, ports=[{"old": p["old"], "new": p["new"]} for p in r["rows"]])}
    r = T.post("/api/replace/review", asked).get_json()
    ok &= check("without a 9300: review, and nothing to prepare", r["ok"] and not r["prepare"] and not r["stops"]
                and "Pick the 9300" in str(T.post("/api/replace/prepare", dict(T.LOGIN, confirm=True, **asked)).get_json()), r)
    r = T.post("/api/replace/text", asked).get_json()
    got = T.get(f"/replace/config/{r['run']}")
    text = got.get_data(as_text=True)
    ok &= check("the text file downloads", got.status_code == 200 and "config.txt" in got.headers["Content-Disposition"] and "\r\nhostname OLD-2960\r\n" in text and text.startswith("! OLD-2960 (WS-C2960X")
                and not any(x in text for x in SECRETS), text[:400])
    step = T.post("/api/replace/undo", dict(T.LOGIN, run=r["run"], confirm=True))
    ok &= check("...with nothing to undo", step.status_code == 400 and "only a text file" in str(step.get_json()))
    ok &= check("...its report says to unplug the old one first", "Unplug the old switch before" in T.get(f"/replace/report/{r['run']}").get_data(as_text=True))
    move = M.load_move(webapp.REPLACE_DIR, r["run"])[1]
    after = M.not_taken(move, M.config_lines(new.cli.running))
    ok &= check("...and after the swap only its own lines are compared", after["missing"] == [] and after["extra"] == [], after)
    ok &= check("another website can't start it", T.client.post("/api/replace/undo", data="x", headers=T.HOST).status_code == 415
                and T.client.post("/api/replace/text", json=asked, headers={"Host": "evil.example"}).status_code == 403)
    ok &= check("it can be deleted, without touching moves", T.post("/api/saved/delete", {"kind": "replacements", "name": r["run"]}).status_code == 200
                and T.get("/api/replace/runs").get_json()["total"] == 1)
    ok &= check("the page opens", "Replace a switch" in T.get("/replace").get_data(as_text=True))
    return ok


def syntax():
    src = Path(webapp.__file__).resolve().parent / "replaceswitch.py"
    ast.parse(src.read_text(encoding="utf-8"), feature_version=(3, 9))
    return check("runs on Python 3.9", True)


def main():
    if len(sys.argv) > 1:                            # the part through the app, started below
        return through_the_app()
    child = subprocess.Popen([sys.executable, "-X", "utf8", __file__, "app"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             encoding="utf-8", env=dict(os.environ, PA_DATA_DIR=tempfile.mkdtemp(prefix="pa-replace-app-")))
    results = [matching(), planning(), syntax()]
    print(child.communicate()[0], end="")
    results.append(child.returncode == 0)
    print("\nALL PASSED" if all(results) else "\nSOME CHECKS FAILED")
    return all(results)


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
