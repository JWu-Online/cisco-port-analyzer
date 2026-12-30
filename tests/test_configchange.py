"""
Config change test: checking what's typed, reading a config, what gets sent to remove a line, and full runs through
the web app on pretend switches whose config really changes (telnet and SSH).

    python tests/test_configchange.py
"""

import ast
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("PA_DATA_DIR", tempfile.mkdtemp(prefix="pa-config-test-"))

import configchange as C  # noqa: E402
import snmp_fakes as F  # noqa: E402
import app as webapp  # noqa: E402
from mock_switch import ConfigCLI, SSHSwitch, TelnetSwitch  # noqa: E402

F.install_keyring()          # a pretend Credential Manager: the real one is never read or written

SUBNET = "permit 100.110.12.0 0.0.0.255"
ACL = "ip access-list standard SNMP-Access"
SECRET = "S3cretComm"
IOS = f"""
version 15.2
snmp-server community {SECRET} RO SNMP-Access
access-list 10 permit 10.0.1.5
access-list 10 permit 10.0.1.6
!
ip access-list standard SNMP-Access
 permit 10.0.5.0 0.0.0.255
 {SUBNET}
!
interface GigabitEthernet1/0/1
 description desk
 switchport access vlan 20
!
interface GigabitEthernet1/0/2
 description printer
 switchport access vlan 20
!
line vty 0 4
 transport input telnet
"""


def check(label, condition, detail=""):
    print(("  PASS  " if condition else "  FAIL  ") + label + (f"   ({detail})" if detail and not condition else ""))
    return bool(condition)


def typed():
    ok = True
    print("\nChecking what was typed")
    lines, bad = C.clean_lines(f"configure terminal\n{ACL}\n  {SUBNET}\n!\n\nend\nwrite memory\n", "config")
    ok &= check("blank lines, !, configure terminal, end and write memory are left out",
                lines == [ACL, SUBNET] and not bad, (lines, bad))
    for text in ("reload", "rel", "do reload", "erase startup-config", "write erase", "delete flash:x", "copy a b",
                 "format flash:", "hostname X", "banner motd ^C", "no access-list 10 permit 10.0.1.5",
                 "description what?", "no reload", "ip a\x07b"):
        lines, bad = C.clean_lines(text, "config")
        ok &= check(f"config: {text!r} is refused", not lines and len(bad) == 1, (lines, bad))
    for text in ("shutdown", "no shutdown", "no ip access-list standard X", "vlan 20", "name Staff", "exit",
                 "description copy room"):
        ok &= check(f"config: {text!r} is allowed", C.clean_lines(text, "config") == ([text], []))
    ok &= check("look only: show, ping and traceroute", C.clean_lines("show vlan\nsh run | inc snmp\nping 10.0.0.1\n"
                                                                     "traceroute 10.0.0.1", "show")[1] == [])
    for text in ("configure terminal", "reload", "show run | redirect tftp://1.1.1.1/x", "show run | tee x",
                 "show run > x", "clear counters", "showx", "show"):
        lines, bad = C.clean_lines(text, "show")
        ok &= check(f"look only: {text!r} is refused", not lines and len(bad) == 1, (lines, bad))
    ok &= check("nothing typed", C.clean_lines(" \n!\n", "config")[1] == ["Type at least one command."])
    ok &= check("too many lines", "101 lines" in C.clean_lines("x\n" * 101, "config")[1][0])
    ok &= check("a refused line's secret isn't repeated",
                SECRET not in str(C.clean_lines(f"snmp-server community {SECRET}?", "config")))
    notes = " ".join(C.careful(["no ip access-list standard SNMP-Access", "switchport trunk allowed vlan 20",
                                "shutdown", "line vty 0 4"]))
    ok &= check("warnings: whole list, trunk VLANs, shutdown, how you log in",
                all(w in notes for w in ("deletes the whole access list", "replaces the trunk's whole VLAN list",
                                         "turns the port off", "lock you out")), notes)
    ok &= check("no warning for an ACL line, or for adding a trunk VLAN",
                C.careful([ACL, SUBNET, "switchport trunk allowed vlan add 20", "no shutdown"]) == [])
    return ok


def reading():
    ok = True
    print("\nReading a config")
    ents = C.entries(IOS)
    ok &= check("a line knows its section", ((ACL,), SUBNET) in ents and ((), "version 15.2") in ents)
    ok &= check("found inside the section", C.find(ents, SUBNET, ACL) == [((ACL,), SUBNET)])
    ok &= check("spaces and capitals don't matter", len(C.find(ents, "  PERMIT 100.110.12.0  0.0.0.255 ")) == 1)
    ok &= check("only the whole line counts", C.find(ents, "permit 100.110.12.0") == []
                and C.close_to(ents, "permit 100.110.12.0") == [((ACL,), SUBNET)])
    ok &= check("another section: not found", C.find(ents, SUBNET, "ip access-list standard Other") == [])
    ok &= check("interface * is every port", len(C.find(ents, "switchport access vlan 20", "interface *")) == 2)
    ok &= check("a short port name, and not 1/0/1 for 1/0/10",
                len(C.find(ents, "switchport access vlan 20", "interface Gi1/0/2")) == 1
                and C.find(C.entries("interface GigabitEthernet1/0/10\n shutdown"), "shutdown", "int Gi1/0/1") == []
                and C.find(C.entries("interface GigabitEthernet1/0/10\n shutdown"), "shutdown", "interface Gi1/0/1") == [])
    numbered = C.entries("ip access-list standard A\n 10 permit any\n 20 deny any")
    ok &= check("an access list line without its number", C.find(numbered, "permit any") == [(("ip access-list standard A",),
                                                                                              "10 permit any")])
    dell = C.entries("vlan database\nvlan 20\nexit\n!\ninterface ethernet g1\ndescription desk\nexit\nip ssh server\n"
                     "interface vlan 20\nname Staff\nexit\n", "dell_powerconnect")
    ok &= check("Dell sections aren't indented", (("interface ethernet g1",), "description desk") in dell
                and ((), "ip ssh server") in dell and (("vlan database",), "vlan 20") in dell, dell)
    flat = C.entries("hostname D\nip ssh server\nsnmp-server community X ro\ninterface vlan 20\nname Staff\nexit\nclock timezone -5\nsntp server 1.1.1.1\n", "dell_powerconnect")
    ok &= check("...and a Dell line outside a section isn't inside the line above it", [t for p, t in flat if p] == ["name Staff"]
                and C.removal_lines(C.find(flat, "sntp server 1.1.1.1"), "dell_powerconnect") == ["no sntp server 1.1.1.1"], flat)
    banner = C.entries("banner motd ^C\nshutdown\n ip x\n^C\nversion 1\nbanner login ^Chi^C\nip y")
    ok &= check("a banner's text isn't configuration", banner == [((), "version 1"), ((), "ip y")], banner)
    nested = C.entries("router bgp 1\n  vrf a\n    network x\n  vrf b\n    network x")
    ok &= check("sections inside sections", [p for p, t in nested if t == "network x"]
                == [("router bgp 1", "vrf a"), ("router bgp 1", "vrf b")])
    return ok


def removing():
    ok = True
    print("\nWhat removing sends")
    ents = C.entries(IOS)
    ok &= check("go into the section, no <line>, leave", C.removal_lines(C.find(ents, SUBNET), "cisco_ios")
                == [ACL, f"no {SUBNET}", "exit"])
    ok &= check("a numbered list on a Catalyst goes through the list, so the rest of it stays",
                C.removal_lines(C.find(ents, "access-list 10 permit 10.0.1.5"), "cisco_ios")
                == ["ip access-list standard 10", "no permit 10.0.1.5", "exit"])
    ok &= check("extended numbers", C.removal_lines([((), "access-list 101 permit ip any any")], "cisco_ios")[0]
                == "ip access-list extended 101")
    ok &= check("removing a 'no' line takes the 'no' off", C.removal_lines([((), "no ip http server")], "cisco_ios")
                == ["ip http server"])
    ok &= check("a warning when the list would have no permit left",
                C.emptied(C.entries("ip access-list standard A\n permit any"), [(("ip access-list standard A",), "permit any")])
                and C.emptied(C.entries("access-list 5 permit 1.1.1.1"), [((), "access-list 5 permit 1.1.1.1")])
                and not C.emptied(ents, C.find(ents, SUBNET))
                and not C.emptied(ents, C.find(ents, "access-list 10 permit 10.0.1.5"))
                and not C.emptied(ents, C.find(ents, "description desk")))
    gone, new = C.compare([((), "a"), ((), "b"), ((), "b")], [((), "b"), ((), "c")])
    ok &= check("compare counts repeats", gone == [((), "a"), ((), "b")] and new == [((), "c")], (gone, new))
    ok &= check("already there", C.already_there(ents, [ACL, SUBNET]) and not C.already_there(ents, [ACL, "permit any"])
                and not C.already_there(ents, [SUBNET]) and not C.already_there(ents, [ACL, f"no {SUBNET}"]))
    denied = C.entries("ip access-list standard A\n permit 1.1.1.1\n deny any")
    ok &= check("a permit that would land after deny any is caught; with a number it's fine",
                "Put a number" in C.behind_deny(denied, ["ip access-list standard A", "permit 2.2.2.2"])
                and not C.behind_deny(denied, ["ip access-list standard A", "15 permit 2.2.2.2"])
                and not C.behind_deny(ents, [ACL, "permit 2.2.2.2"]))
    said = {"% Duplicate sequence number": True, "ERROR: bad": True, "% Invalid input detected at '^' marker.": True,
            "%Warning: portfast should only be enabled": False, "% Warning: x": False,
            "%LINK-3-UPDOWN: Interface": False, "": False, "Enter configuration commands": False}
    ok &= check("what counts as refused", all(C.refused(k) == v for k, v in said.items()),
                [k for k, v in said.items() if C.refused(k) != v])
    return ok


LOGIN = {"username": "netops", "password": "sw-pass"}


class Lab:
    """Pretend switches, on the app's switch list."""

    def __init__(self):
        self.servers, self.rows, self.clis = [], [], {}

    def add(self, name, config=IOS, vendor="cisco_ios", protocol="telnet", password="sw-pass", **kw):
        cli = ConfigCLI(name, config, vendor=vendor, **kw)
        if protocol == "ssh":
            server = SSHSwitch(cli, "netops", password)
        else:
            prompt = {"dell_powerconnect": "User Name:", "aruba_mas": "User: "}.get(vendor, "Username: ")
            server = TelnetSwitch(cli, "netops", password, user_prompt=prompt)
        self.servers.append(server)
        self.clis[name] = cli
        self.rows.append({"address": f"127.0.0.1:{server.port}", "type": vendor, "protocol": protocol, "building": "B",
                          "location": "", "name": name})
        return cli

    def at(self, *names):
        return [r["address"] for n in names for r in self.rows if r["name"] == n]

    def save(self):
        webapp.save_switches(self.rows)

    def close(self):
        for s in self.servers:
            s.stop()


client = webapp.app.test_client()
HOST = {"Host": f"127.0.0.1:{webapp.PORT}"}


def post(path, body):
    return client.post(path, json=body, headers=HOST)


def get(path):
    return client.get(path, headers=HOST)


def run(path, body):
    """Start a run and wait for it: (status when it couldn't start, or the finished job with results by name)."""
    time.sleep(1.1)                                  # runs are saved in folders named to the second
    r = post(path, dict(LOGIN, **body))
    if r.status_code != 200:
        return r.get_json()
    for _ in range(600):
        job = get("/api/config/job").get_json()
        if job["state"] != "running":
            job["by"] = {x["name"]: x for x in job.get("results", [])}
            return job
        time.sleep(0.1)
    raise SystemExit("the run never finished")


def states(job):
    return {n: r["state"] for n, r in job.get("by", {}).items()}


def saved_text():
    return "\n".join(p.read_text(encoding="utf-8") for p in webapp.CONFIG_DIR.rglob("*") if p.is_file())


def full_runs(part):
    """part: "change", "wrong" or "remove". Each runs in a process of its own (see main), so they go side by side."""
    ok = True
    lab = Lab()
    base = IOS if part == "remove" else IOS.replace(f" {SUBNET}\n", "")
    a = lab.add("SW-A", base)
    b = lab.add("SW-B", base)
    has = lab.add("SW-HAS")
    deny = lab.add("SW-DENY", "version 1\nhostname x\nip access-list standard SNMP-Access\n permit 10.0.5.0 0.0.0.255\n deny any\n")
    nexus = lab.add("SW-NX", base, vendor="cisco_nxos", protocol="ssh")
    dell = lab.add("SW-DELL", "vlan database\nexit\nip ssh server\ninterface ethernet g1\ndescription desk\nexit\n"
                              "interface ethernet g2\ndescription printer\nexit\n", vendor="dell_powerconnect",
                   asks={"copy running-config startup-config": "Are you sure you want to save? (y/n) "})
    aruba = lab.add("SW-ARUBA", base, vendor="aruba_mas")
    refuses = lab.add("SW-REFUSES", base, refuse={SUBNET: "% Invalid input detected at '^' marker.\n"})
    asks = lab.add("SW-ASKS", base, asks={"no vlan 5": "Really? [confirm]"})
    ripple = lab.add("SW-RIPPLE", ripple={f"no {SUBNET}": "permit 10.0.5.0 0.0.0.255"})
    nosave = lab.add("SW-NOSAVE", base, save_says="startup-config file open failed (Device or resource busy)\n%Error\n")
    drops = lab.add("SW-DROPS", base, drop_on=SUBNET)
    lab.add("SW-WRONGPW", base, password="another-password")
    limited = lab.add("SW-LIMITED", base, start_enabled=False, enable_secret="other")
    lab.save()
    send = {"mode": "config", "commands": f"{ACL}\n{SUBNET}", "confirm": True}

    try:
        if part == "change":
            print("\nLook only")
            a.outputs["show snmp"] = f"Community name: x\nsnmp-server community {SECRET} RO\n"
            job = run("/api/config/run", {"mode": "show", "commands": "show snmp", "addresses": lab.at("SW-A", "SW-B")})
            ok &= check("each switch's answer; one that doesn't know the command is a problem",
                        states(job) == {"SW-A": "ran", "SW-B": "problem"} and "snmp-server community" in job["by"]["SW-A"]["sent"][0]["out"], job)
            ok &= check("secrets in the answer are masked", SECRET not in json.dumps(job) and "<removed>" in json.dumps(job))
            ok &= check("never went into config mode", "configure terminal" not in a.commands + b.commands)

            print("\nChanging the config")
            n = len(a.commands)
            r = post("/api/config/run", dict(LOGIN, mode="config", commands=SUBNET, addresses=lab.at("SW-A")))
            ok &= check("without the confirm nothing is sent", r.status_code == 400 and len(a.commands) == n)
            r = post("/api/config/preview", dict(LOGIN, mode="config", commands=f"{ACL}\n{SUBNET}\nsnmp-server community {SECRET} RO",
                                                 addresses=lab.at("SW-A", "SW-NX"))).get_json()
            ok &= check("preview: the lines (masked), a note about two kinds of switch, and no switch contacted",
                        r["lines"][:2] == [ACL, SUBNET] and SECRET not in json.dumps(r) and "2 kinds" in " ".join(r["notes"])
                        and len(a.commands) == n, r)
            job = run("/api/config/run", dict(send, addresses=lab.at("SW-A", "SW-B", "SW-HAS", "SW-NX", "SW-ARUBA")))
            ok &= check("changed on each kind; the one that had it is left alone",
                        states(job) == {"SW-A": "changed", "SW-B": "changed", "SW-HAS": "nochange", "SW-NX": "changed",
                                        "SW-ARUBA": "changed"}, [(x["name"], x["state"], x["detail"]) for x in job.get("results", [])] or job)
            ok &= check("the line is in the running-config and the saved config",
                        all(SUBNET in c.show() and SUBNET in c.startup and c.saves == 1 for c in (a, b, nexus, aruba)))
            ok &= check("nothing was typed on the one that had it", "configure terminal" not in has.commands and not has.saves)
            ok &= check("shows exactly what was added", job["by"]["SW-A"]["added"] == [{"section": ACL, "line": SUBNET}]
                        and job["by"]["SW-A"]["removed"] == [])

            job = run("/api/config/run", dict(send, addresses=lab.at("SW-DENY")))
            ok &= check("a permit that would go after deny any isn't sent", states(job) == {"SW-DENY": "problem"}
                        and "Put a number" in job["by"]["SW-DENY"]["detail"] and "configure terminal" not in deny.commands)
            job = run("/api/config/run", {"mode": "config", "confirm": True, "commands": "interface ethernet g1\ndescription lab",
                                          "addresses": lab.at("SW-DELL")})
            ok &= check("Dell: changed, and its save question is answered yes", states(job) == {"SW-DELL": "changed"}
                        and job["by"]["SW-DELL"]["saved"] and dell.saves == 1 and "description lab" in dell.startup, job)
            job = run("/api/config/run", {"mode": "config", "confirm": True, "save": False, "commands": "ip http server",
                                          "addresses": lab.at("SW-A")})
            ok &= check("save unticked: changed, not saved", states(job) == {"SW-A": "changed"} and not job["by"]["SW-A"]["saved"]
                        and "ip http server" in a.show() and "ip http server" not in a.startup)

        if part == "wrong":
            print("\nWhen something goes wrong")
            untouched = lab.add("SW-LATER", base)
            lab.save()
            job = run("/api/config/run", dict(send, commands=f"{ACL}\n{SUBNET}\npermit 9.9.9.9", addresses=lab.at("SW-REFUSES", "SW-LATER")))
            ok &= check("a refused line: stop there, don't save, and leave the next switch alone",
                        states(job) == {"SW-REFUSES": "problem", "SW-LATER": "untouched"} and refuses.saves == 0
                        and "permit 9.9.9.9" not in refuses.commands and untouched.commands == [], job.get("by") or job)
            ok &= check("it says which line, and what the switch said", "refused" in job["by"]["SW-REFUSES"]["detail"]
                        and "Invalid input" in job["by"]["SW-REFUSES"]["sent"][-1]["out"] and not refuses.in_config)
            job = run("/api/config/run", dict(send, stop_on_problem=False, addresses=lab.at("SW-REFUSES", "SW-LATER")))
            ok &= check("stop at the first problem unticked: carries on", states(job)["SW-LATER"] == "changed", job)
            job = run("/api/config/run", {"mode": "config", "confirm": True, "commands": "no vlan 5\nno vlan 6",
                                          "addresses": lab.at("SW-ASKS")})
            ok &= check("a yes/no question is answered no, and it stops", states(job) == {"SW-ASKS": "problem"}
                        and "answered no" in job["by"]["SW-ASKS"]["detail"] and "n" in asks.commands
                        and "no vlan 6" not in asks.commands and asks.saves == 0, job)
            job = run("/api/config/run", dict(send, addresses=lab.at("SW-NOSAVE")))
            ok &= check("changed but not saved is a problem, and says so", states(job) == {"SW-NOSAVE": "problem"}
                        and "saving it was refused" in job["by"]["SW-NOSAVE"]["detail"] and SUBNET in nosave.show(), job)
            job = run("/api/config/run", dict(send, addresses=lab.at("SW-DROPS")))
            ok &= check("the line dropping partway is a problem, not 'not touched'", states(job) == {"SW-DROPS": "problem"}
                        and "check it by hand" in job["by"]["SW-DROPS"]["detail"] and drops.saves == 0, job)
            last = lab.add("SW-LAST", base)
            lab.save()
            job = run("/api/config/run", dict(send, addresses=lab.at("SW-WRONGPW", "SW-LAST")))
            ok &= check("a wrong password stops the run (so it can't lock the account)",
                        states(job) == {"SW-WRONGPW": "unreachable", "SW-LAST": "untouched"} and last.commands == [], job)
            job = run("/api/config/run", dict(send, addresses=lab.at("SW-LIMITED")))
            ok &= check("a login that can't see the config changes nothing", states(job) == {"SW-LIMITED": "problem"}
                        and "enable password" in job["by"]["SW-LIMITED"]["detail"] and "configure terminal" not in limited.commands, job)

        if part == "remove":
            print("\nFind and remove")
            r = post("/api/config/remove", dict(LOGIN, addresses=lab.at("SW-A"), confirm=True))
            ok &= check("remove needs a find first", r.status_code == 409)
            spots = lab.at("SW-A", "SW-B", "SW-HAS", "SW-NX", "SW-DENY", "SW-RIPPLE")
            job = run("/api/config/find", {"line": SUBNET, "section": ACL, "addresses": spots})
            ok &= check("finds which switches have it", states(job) == {"SW-A": "found", "SW-B": "found", "SW-HAS": "found",
                        "SW-NX": "found", "SW-DENY": "notfound", "SW-RIPPLE": "found"}, job)
            ok &= check("shows where, and what removing it would send", job["by"]["SW-A"]["hits"] == [{"section": ACL, "line": SUBNET}]
                        and job["by"]["SW-A"]["send"] == [ACL, f"no {SUBNET}", "exit"] and "_hits" not in job["by"]["SW-A"])
            ok &= check("looking changed nothing", not any(
                "configure terminal" in s.commands for s in (a, b, has, nexus)))
            r = post("/api/config/remove", dict(LOGIN, addresses=lab.at("SW-DENY"), confirm=True))
            ok &= check("only switches that have it can be picked", r.status_code == 400 and "found" in str(r.get_json()))
            r = post("/api/config/remove", dict(LOGIN, addresses=lab.at("SW-A")))
            ok &= check("removing needs the confirm too", r.status_code == 400 and SUBNET in a.show())
            b.handle("configure terminal"), b.handle("interface GigabitEthernet1/0/1"), b.handle("end")
            job = run("/api/config/remove", {"addresses": lab.at("SW-A", "SW-HAS", "SW-NX"), "confirm": True})
            ok &= check("removed and saved on the ticked ones", set(states(job).values()) == {"changed"} and len(job["by"]) == 3
                        and all(SUBNET not in s.show() and SUBNET not in s.startup for s in (a, has, nexus)), job)
            ok &= check("the rest of the list, and the unticked switch, are as they were",
                        "permit 10.0.5.0 0.0.0.255" in a.show() and SUBNET in b.show())
            ok &= check("a second remove needs a new find",
                        post("/api/config/remove", dict(LOGIN, addresses=lab.at("SW-B"), confirm=True)).status_code == 409)

            run("/api/config/find", {"line": SUBNET, "addresses": lab.at("SW-RIPPLE")})
            job = run("/api/config/remove", {"addresses": lab.at("SW-RIPPLE"), "confirm": True})
            ok &= check("something else went too: a problem, and not saved", states(job) == {"SW-RIPPLE": "problem"}
                        and "1 more line went" in job["by"]["SW-RIPPLE"]["detail"] and SUBNET in ripple.startup, job)
            job = run("/api/config/find", {"line": "access-list 10 permit 10.0.1.5", "addresses": lab.at("SW-B")})
            job = run("/api/config/remove", {"addresses": lab.at("SW-B"), "confirm": True})
            ok &= check("one line of a numbered list: the rest of the list stays", states(job) == {"SW-B": "changed"}
                        and "access-list 10 permit 10.0.1.5" not in b.show() and "access-list 10 permit 10.0.1.6" in b.show(), job)
            run("/api/config/find", {"line": "switchport access vlan 20", "section": "interface *", "addresses": lab.at("SW-B")})
            b.handle("configure terminal"), b.handle("interface GigabitEthernet1/0/2")
            b.handle("no switchport access vlan 20"), b.handle("end")
            job = run("/api/config/remove", {"addresses": lab.at("SW-B"), "confirm": True})
            ok &= check("the config changed since the find: left alone", states(job) == {"SW-B": "problem"}
                        and "changed since you looked" in job["by"]["SW-B"]["detail"]
                        and " switchport access vlan 20" in b.show(), job)
            job = run("/api/config/find", {"line": f"snmp-server community {SECRET} RO SNMP-Access", "addresses": lab.at("SW-B")})
            ok &= check("a line with a secret can be found, and is shown masked", states(job) == {"SW-B": "found"}
                        and SECRET not in json.dumps(job) and "<removed>" in job["by"]["SW-B"]["hits"][0]["line"], job)

            print("\nStopping, and the guards")
            slow = lab.at("SW-A", "SW-B", "SW-HAS", "SW-ARUBA")
            time.sleep(1.1)
            first = post("/api/config/run", dict(LOGIN, mode="config", commands="ip domain-lookup", addresses=slow, confirm=True))
            again = post("/api/config/run", dict(LOGIN, mode="show", commands="show clock", addresses=slow))
            post("/api/config/stop", {})
            while get("/api/config/job").get_json()["state"] == "running":
                time.sleep(0.1)
            job = get("/api/config/job").get_json()
            ok &= check("a second run while one is going is refused", first.status_code == 200 and again.status_code == 409)
            ok &= check("stop leaves the rest untouched, and the record is still saved", job["state"] == "stopped"
                        and [r["state"] for r in job["results"]][-1] == "untouched" and job["report_file"], job)
            bad = post("/api/config/run", {"mode": "show", "commands": "show clock", "addresses": ["10.9.9.9"], **LOGIN}).get_json()
            ok &= check("a switch that isn't on the list is refused", "Not on your switch list" in str(bad), bad)
            bad = post("/api/config/run", {"mode": "show", "commands": "show clock", "addresses": []}).get_json()
            ok &= check("no switch ticked", "Tick at least one switch." in bad["problems"], bad)
            bad = post("/api/config/run", {"mode": "show", "commands": "show clock", "addresses": slow}).get_json()
            ok &= check("no password", "Enter the password." in bad["problems"], bad)
            ok &= check("another site can't use it: wrong Host 403, not JSON 415",
                        client.post("/api/config/run", json={}, headers={"Host": "evil.example"}).status_code == 403
                        and client.post("/api/config/run", data="x", headers=HOST).status_code == 415)

            print("\nThe saved record")
            runs = get("/api/config/runs").get_json()
            change = [r for r in runs["runs"] if r["kind"] == "remove"][-1]
            got = get(f"/api/config/runs/{change['run']}").get_json()
            ok &= check("who, what and the results", change["who"] == "netops" and SUBNET in change["title"]
                        and len(got["results"]) == 3 and got["results"][0]["removed"][0]["line"] == SUBNET, change)
            before = sorted((webapp.CONFIG_DIR / change["run"] / "before").iterdir())
            ok &= check("each switch's config from before the change", len(before) == 3
                        and all(SUBNET in p.read_text(encoding="utf-8") for p in before))
            text = saved_text()
            ok &= check("no password or community anywhere in it", "sw-pass" not in text and SECRET not in text and "<removed>" in text)
            ok &= check("a made-up run name is a 404", get("/api/config/runs/..").status_code == 404
                        and get("/api/config/runs/20200101-000000").status_code == 404)
            r = post("/api/saved/delete", {"kind": "config", "name": change["run"]})
            ok &= check("one can be deleted", r.status_code == 200 and not (webapp.CONFIG_DIR / change["run"]).exists())
            page = get("/config").get_data(as_text=True)
            ok &= check("the page, and the link on the main page", "Config change" in page and 'href="/config"' in get("/").get_data(as_text=True))
    finally:
        lab.close()
    return ok


def pilot():
    """The order switches go in, without any switch."""
    ok = True
    print("\nOne first, then groups")
    import threading
    chosen = [{"address": str(i), "name": "", "type": "cisco_ios", "protocol": "telnet"} for i in range(12)]
    now, most, before_change, lock = [0], [0], [0], threading.Lock()
    seen = []

    def work(switch, _login, _timeout):
        with lock:
            now[0] += 1
            most[0] = max(most[0], now[0])
            if "changed" not in seen:
                before_change[0] = max(before_change[0], now[0])
        time.sleep(0.05)
        state = "unreachable" if switch["address"] in ("0", "1") else "changed"
        with lock:
            now[0] -= 1
            seen.append(state)
        return C._result(switch, state)
    job = C.Job("change", "x")
    C.run_job(job, chosen, {"telnet": None}, {}, work, True, True, tempfile.mkdtemp(prefix="pa-pilot-"))
    ok &= check("switches that are down don't count: one at a time until it worked, then 5", before_change[0] == 1
                and most[0] == 5 and len(job.results) == 12 and job.state == "done", (before_change, most, job.state))
    return ok


def syntax():
    print("\nPython 3.9")
    for name in ("configchange.py", "app.py"):
        ast.parse((ROOT / "src" / name).read_text(encoding="utf-8"), feature_version=(3, 9))
    return check("the code is Python 3.9", True)


PARTS = ("change", "wrong", "remove")


def main():
    if len(sys.argv) > 1:                            # one part, started below
        return full_runs(sys.argv[1])
    children = [subprocess.Popen([sys.executable, "-X", "utf8", __file__, part], stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                 env=dict(os.environ, PA_DATA_DIR=tempfile.mkdtemp(prefix=f"pa-config-{part}-")))
                for part in PARTS]                   # each with its own data folder
    results = [typed(), reading(), removing(), pilot(), syntax()]
    for child in children:
        print(child.communicate()[0], end="")
        results.append(child.returncode == 0)
    print("\nALL PASSED" if all(results) else "\nSOME CHECKS FAILED")
    return all(results)


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
