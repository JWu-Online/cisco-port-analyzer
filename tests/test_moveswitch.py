"""
Move a switch: the new config, what stops it, writing it on a pretend switch, what happens when that goes wrong, and the
steps through the web app.

    python tests/test_moveswitch.py
"""

import ast
import os
import subprocess
import sys
import tempfile
import threading
from collections import Counter
from pathlib import Path

os.environ.setdefault("PA_DATA_DIR", tempfile.mkdtemp(prefix="pa-move-test-"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_configchange as T  # noqa: E402  (the web client and helpers)
import configchange as C  # noqa: E402
import moveswitch as M  # noqa: E402
import switches as sw  # noqa: E402
from mock_switch import MoveCLI, TelnetSwitch  # noqa: E402

check, webapp = T.check, T.webapp
SECRETS = ("S3cretComm", "$1$abcd$EfGh[1]xyz", "0822455D0A16")
LOGIN = sw.Login("netops", "sw-pass", "")

CONFIG = r"""version 15.2
service password-encryption
hostname OLD-SW
enable secret 5 $1$abcd$EfGh[1]xyz
username netops privilege 15 password 7 0822455D0A16
vtp domain CORP
vtp mode transparent
crypto pki certificate chain TP-self-signed-1
 certificate self-signed 01
  3082022B 30820194 A0030201 02020101 300D0609 2A864886 F70D0101 04050030
  31312F30 2D060355 04031326
  	quit
spanning-tree vlan 1-4094 priority 24576
vlan 20
 name Staff
!
vlan 30
 name Lab
!
vlan 99
 name Mgmt
!
interface GigabitEthernet1/0/1
 description desk vlan 20 "corner" {a} \ | b?
 switchport access vlan 20
 switchport mode access
 switchport voice vlan 30
 switchport port-security mac-address sticky 0011.2233.4455
!
interface GigabitEthernet1/0/2
 switchport access vlan 30
 switchport mode access
!
interface GigabitEthernet1/0/48
 description uplink
 switchport trunk native vlan 99
 switchport trunk allowed vlan 20,30,99
 switchport mode trunk
!
interface Vlan1
 no ip address
 shutdown
!
interface Vlan99
 ip address 127.0.0.1 255.255.255.0
!
ip default-gateway 127.0.0.254
ip access-list standard SNMP-Access
 permit 127.0.0.0 0.0.0.255
snmp-server community S3cretComm RO SNMP-Access
snmp-server location Old building
snmp-server trap-source Vlan99
banner motd """ + "\x03\nAuthorized use only? Call $5 [desk]\nvlan 20 is not a command here\n\x03" + r"""
line vty 0 15
 login local
 transport input telnet ssh
end
"""
STATUS = """
Port      Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1   desk               connected    20         a-full a-1000 10/100/1000BaseTX
Gi1/0/2                      notconnect   30           auto   auto 10/100/1000BaseTX
Gi1/0/48  uplink             connected    trunk      a-full a-1000 10/100/1000BaseTX
"""
CDP = """-------------------------
Device ID: DIST-1.example.edu
Entry address(es):
  IP address: 10.0.0.9
Platform: cisco WS-C3850-24T,  Capabilities: Router Switch IGMP
Interface: GigabitEthernet1/0/48,  Port ID (outgoing port): TenGigabitEthernet1/1/4
"""
OUTPUTS = {
    "show vtp status": "VTP Version                     : 2\nVTP Operating Mode              : Transparent\nVTP Domain Name                 : CORP\n",
    "show vlan brief": "VLAN Name                             Status    Ports\n---- -------------------------------- --------- ----\n"
                       "1    default                          active\n20   Staff                            active    Gi1/0/1\n"
                       "30   Lab                              active    Gi1/0/2\n99   Mgmt                             active\n1002 fddi-default act/unsup\n",
    "show version": "Cisco IOS Software, C2960X Software\ncisco WS-C2960X-48FPD-L (APM86XXX) processor\nConfiguration register is 0xF\n",
    "dir flash:": "Directory of flash:/\n\n122185728 bytes total (90000000 bytes free)\n",
    "show interfaces status": STATUS, "show interfaces description": "Interface   Status   Protocol Description\nGi1/0/1   up  up   desk\n",
    "show cdp neighbors detail": CDP, "show lldp neighbors detail": "% LLDP is not enabled\n"}
FORM = {"ip": "10.9.0.5", "mask": "255.255.255.0", "gateway": "10.9.0.1", "hostname": "NEW-SW", "location": "New building", "building": "N",
        "uplink": "Gi1/0/48", "management_vlan": "199", "drop_sticky": True,
        "vlans": [{"old": "1", "new": "1", "name": ""}, {"old": "20", "new": "30", "name": ""}, {"old": "30", "new": "45", "name": "NewLab"},
                  {"old": "99", "new": "199", "name": ""}, {"old": "", "new": "60", "name": "Cameras"}]}


def shown(config=CONFIG):
    return config.replace("\x03", "^C")


def facts(config=CONFIG, startup=None, tcl=True, address="127.0.0.1:23", **outputs):
    return M.facts_from({"address": address, "type": "cisco_ios", "protocol": "telnet", "name": "OLD-SW"}, shown(config),
                        shown(startup or config), dict({"vtp": OUTPUTS["show vtp status"], "vlans": OUTPUTS["show vlan brief"],
                        "version": OUTPUTS["show version"], "flash": OUTPUTS["dir flash:"], "status": STATUS, "cdp": CDP, "lldp": "",
                        "descriptions": OUTPUTS["show interfaces description"]}, **outputs), tcl)


def form(**changes):
    got, bad = M.clean_form(dict(FORM, **changes))
    assert not bad, bad
    return got


def planning():
    ok = True
    print("\nThe new config")
    f = facts()
    ok &= check("what it is now", f["management"] == {"where": "Vlan99", "ip": "127.0.0.1", "mask": "255.255.255.0"} and f["gateways"] == ["127.0.0.254"]
                and f["model"] == "WS-C2960X-48FPD-L" and f["vtp"]["in_config"] and f["saved"] and f["free"] == 90000000 and f["sticky"] == 1
                and [v["ports"] for v in f["vlans"]] == [0, 1, 2, 0], {k: v for k, v in f.items() if k != "_text"})
    ok &= check("its uplink, and who's on it", f["uplinks"] == [{"port": "Gi1/0/48", "header": "interface GigabitEthernet1/0/48", "status": "connected",
                                                                "heard": "DIST-1"}], f["uplinks"])
    p = M.build(f, form())
    new = "\n".join(p["lines"])
    ok &= check("nothing in the way", p["stops"] == [], p["stops"])
    for want in ("hostname NEW-SW", "interface Vlan199\n ip address 10.9.0.5 255.255.255.0", "ip default-gateway 10.9.0.1",
                 "snmp-server location New building", "snmp-server trap-source Vlan199", "vlan 30\n name Staff", "vlan 45\n name NewLab",
                 "vlan 199\n name Mgmt", "vlan 60\n name Cameras", " switchport access vlan 30\n switchport mode access\n switchport voice vlan 45",
                 " switchport trunk native vlan 199\n switchport trunk allowed vlan 30,45,199", "spanning-tree vlan 1-4094 priority 24576",
                 'description desk vlan 20 "corner" {a} \\ | b?', "vlan 20 is not a command here", "enable secret 5 $1$abcd$EfGh[1]xyz"):
        ok &= check(f"has {want.splitlines()[0].strip()!r}" + (" and what follows" if "\n" in want else ""), want in new, new)
    ok &= check("nothing left of the old VLAN and address", "Vlan99" not in new and "127.0.0.1 " not in new and "0011.2233.4455" not in new
                and "vlan 20\n name" not in new)
    changed = {ln for ln in M.config_lines(shown()) if ln not in p["lines"]}
    ok &= check("only those lines changed", len(changed) == 14, sorted(changed))
    ok &= check("a list, a range of its own and a wide range", [M._renumber(f"switchport trunk allowed vlan {v}", {20: 40, 21: 41, 5: 5}) for v in
                                                               ("20,7", "20-21", "10-30", "5,9-10")] ==
                [f"switchport trunk allowed vlan {v}" for v in ("7,40", "40,41", "10-30,40,41", "5,9-10")])
    ok &= check("what's shown has no password", not any(s in str((p["removed"], p["added"], p["warnings"])) for s in SECRETS))
    ok &= check("warns: old addresses left, the other end, spanning tree, port security",
                all(any(w in x for x in p["warnings"]) for w in ("permit 127.0.0.0", "other end", "spanning-tree", "Port security")), p["warnings"])
    print("\nThe report")
    said = [(c["what"], c["section"], c["before"], c["after"]) for c in p["changes"]]
    for want in (("Name", "", "hostname OLD-SW", "hostname NEW-SW"), ("VLAN number", "", "vlan 20", "vlan 30"), ("VLAN number", "", "vlan 30", "vlan 45"),
                 ("VLAN name", "vlan 30", "name Lab", "name NewLab"), ("New VLAN", "", "", "vlan 60"), ("VLAN name", "vlan 60", "", "name Cameras"),
                 ("IP address", "interface Vlan99", "ip address 127.0.0.1 255.255.255.0", "ip address 10.9.0.5 255.255.255.0"),
                 ("Gateway", "", "ip default-gateway 127.0.0.254", "ip default-gateway 10.9.0.1"),
                 ("Port security", "interface GigabitEthernet1/0/1", "switchport port-security mac-address sticky 0011.2233.4455", "")):
        ok &= check(f"{want[0]}: {want[2] or 'nothing'} -> {want[3] or 'nothing'}", want in said, said)
    ok &= check("a VLAN name that stays isn't a change", not any("Staff" in str(c) for c in said), said)

    def lines_of(lines):
        return Counter(ln.strip() for ln in lines if ln.strip() not in ("", "!"))

    def complete(fct, frm):                                  # the old config with the report's changes is the new config
        got = M.build(fct, frm)
        made = lines_of(M.config_lines(fct["_text"])) - Counter(c["before"] for c in got["changes"]) + Counter(c["after"] for c in got["changes"] if c["after"])
        return made == lines_of(got["lines"])
    ok &= check("it has every change, and nothing else", complete(f, form()))
    bare = CONFIG.replace("ip default-gateway 127.0.0.254\n", "").replace("snmp-server location Old building\n", "").replace(" name Lab\n", "")
    ok &= check("...with a gateway, a location and a VLAN name that weren't there", complete(facts(bare), form()))
    ok &= check("...with the location left out", complete(f, form(location="")))
    leaky = facts(CONFIG.replace("Old building", "x").replace(" switchport access vlan 30", " switchport access vlan 30\n authentication event fail action authorize vlan 30"))
    ok &= check("no password in it", not any(s in str(M.build(leaky, form())["changes"]) for s in SECRETS))
    old = M.changes_of({"removed": p["removed"], "added": p["added"]})
    ok &= check("a move saved before there was a report still has one", len(old) == len(p["removed"]) + len(p["added"]))

    print("\nWhat's left to do by hand")
    def by_hand(plan):
        return {m["what"].split(",")[0]: m for m in plan["manual"]}
    m = by_hand(p)
    ok &= check("old addresses, SSH keys, port security, words with an old VLAN", set(m) == {"SSH keys", "Port security addresses", "Addresses from the old building",
                "Names and descriptions with an old VLAN number"}, list(m))
    ok &= check("...each with its lines and where they are", m["Addresses from the old building"]["lines"] == [{"section": "ip access-list standard SNMP-Access",
                "line": "permit 127.0.0.0 0.0.0.255"}] and [e["line"][:21] for e in m["Names and descriptions with an old VLAN number"]["lines"]] == ["description desk vlan"], m)
    more = by_hand(M.build(facts(CONFIG.replace("interface Vlan1\n no ip address\n shutdown", "interface GigabitEthernet1/0/3\n switchport mode access\n!\ninterface Vlan1\n ip address 10.77.0.1 255.255.255.0")
                                 .replace("snmp-server community", "snmp-server group NMS v3 priv\nsnmp-server community")), form()))
    ok &= check("SNMPv3 users, another address, ports in VLAN 1", more["SNMPv3 users"]["lines"][0]["line"] == "snmp-server group NMS v3 priv"
                and more["Its other addresses"]["lines"] == [{"section": "interface Vlan1", "line": "ip address 10.77.0.1 255.255.255.0"}]
                and [e["line"] for e in more["Ports in VLAN 1"]["lines"]] == ["interface GigabitEthernet1/0/3"], more)
    ok &= check("words: VLAN numbers that aren't an old one don't count", [M._names_old_vlan(ln, [20]) for ln in
                (" name VLAN0020", " description vlan 200", " description 20 desks", "ip access-group VLAN20_IN in", "interface Vlan20", "vlan 20-30", "hostname VLAN20")]
                == [True, False, False, True, False, False, False])
    ok &= check("its warnings are all still on the review", all(x["text"] in p["warnings"] for x in p["manual"] if x["text"]))
    want = M.plain(p["lines"])
    said = M.came_out_wrong(want, new.replace(" name Staff", " name Stff").replace("0822455D0A16", "0822455D0A17"))
    ok &= check("a bad copy says which lines, without the passwords", any("Didn't come out: name Staff" in x for x in said) and any("instead: name Stff" in x for x in said)
                and "0822455" not in str(said), said)
    ok &= check("...or that it stopped partway", "stopped writing partway" in str(M.came_out_wrong(want, new[:300])))

    kept = M.build(f, form(drop_sticky=False, vlans=[dict(v, new=v["old"], name="") for v in FORM["vlans"] if v["old"]], management_vlan="99"))
    ok &= check("numbers left alone stay exactly as they were", " switchport trunk allowed vlan 20,30,99" in kept["lines"] and not kept["stops"], kept["stops"])

    print("\nWhat stops it")
    def stop(label, words, fct=None, frm=None):
        got = M.build(fct or f, frm or form())["stops"]
        return check(label, any(words in s for s in got), got)
    server = facts(CONFIG.replace("vtp mode transparent\n", ""), vtp=OUTPUTS["show vtp status"].replace("Transparent", "Server"))
    ok &= stop("VTP server mode", "overwrite the VLANs of other switches", server)
    ok &= stop("the management VLAN isn't on the uplink", "doesn't allow the management VLAN 199",
               facts(CONFIG.replace("allowed vlan 20,30,99", "allowed vlan 20,30")))
    ok &= stop("the uplink is shut down", "is shut down", facts(CONFIG.replace(" description uplink", " shutdown")))
    ok &= stop("the management VLAN isn't made", "won't be on the switch", frm=form(management_vlan="200"))
    ok &= stop("a new number that's in use", "already on this switch", frm=form(vlans=[{"old": "20", "new": "30"}, {"old": "99", "new": "199"}]))
    ok &= stop("no tclsh", "no tclsh", facts(tcl=False))
    ok &= stop("a register that skips the startup config", "0x142", facts(version=OUTPUTS["show version"].replace("0xF", "0x142")))
    ok &= stop("no room on flash", "enough room", facts(flash="100 bytes total (90 bytes free)"))
    ok &= stop("no address of its own", "couldn't tell which address", facts(address="10.0.0.77:23", config=CONFIG.replace(" no ip address", " ip address 10.1.1.1 255.0.0.0")))
    for change, words in (({"gateway": "10.8.0.1"}, "isn't in the subnet"), ({"mask": "0.0.0.255"}, "isn't a subnet mask"), ({"ip": "10.9.0.255"}, "first or last"),
                          ({"hostname": "a b"}, "starts with a letter"), ({"ip": "10.9.0"}, "isn't an IP"), ({"location": "what?"}, "can't have ?"),
                          ({"gateway": "10.9.0.5"}, "the same"), ({"vlans": [{"old": "20", "new": "5"}, {"old": "30", "new": "5"}]}, "more than one"),
                          ({"vlans": [{"old": "1", "new": "5"}]}, "VLAN 1 can't"), ({"vlans": [{"old": "20", "new": "1003"}]}, "isn't a VLAN number")):
        _got, bad = M.clean_form(dict(FORM, **change))
        ok &= check(f"typed {change}", any(words in b for b in bad), bad)
    try:
        M.config_lines(shown().rsplit("end", 1)[0])
        ok &= check("half a config is refused", False)
    except ValueError:
        ok &= check("half a config is refused", True)
    return ok


def typing():
    ok = True
    print("\nTyping it in tclsh")
    lines = C.tcl_lines(M.sections(["banner motd ^C hi ^C", " a" + "?" * 300, "x ^C y"]))
    ok &= check("no line too long, and no ? for the switch to answer", max(map(len, lines)) < 240 and "?" not in "".join(lines), max(map(len, lines)))
    ok &= check("a banner's ^C is a real Ctrl-C, others stay", "\\003 hi \\003" in lines[0] and "x ^C y" in lines[-1], (lines[0], lines[-1]))
    return ok


class Pretend:
    def __init__(self, **kw):
        self.cli = MoveCLI("OLD-SW", CONFIG, OUTPUTS, **kw)
        self.server = TelnetSwitch(self.cli, "netops", "sw-pass")
        self.row = {"address": f"127.0.0.1:{self.server.port}", "type": "cisco_ios", "protocol": "telnet", "building": "B", "location": "", "name": "OLD-SW"}

    def prepare(self):
        self.read = M.read_one(self.row, LOGIN, 20)
        self.facts = self.read["_facts"]
        self.plan = M.build(self.facts, form())
        return C.prepare_one(self.row, LOGIN, 20, self.facts, self.plan)


def on_a_switch():
    """Each pretend switch in a thread of its own."""
    out, results = {}, []

    def good():
        s = Pretend()
        r = s.prepare()
        out["read"] = (s.read["state"] == "ran" and "_text" not in s.read["facts"] and not any(x in str(s.read["facts"]) for x in SECRETS), s.read["detail"])
        out["prepared: the startup config is exactly the new one"] = (r["state"] == "prepared" and M.plain(s.cli.startup.split("\n")) == M.plain(s.plan["lines"]), r["detail"])
        out["...with the banner's Ctrl-C and the certificate"] = ("banner motd \x03\n" in s.cli.startup and "31312F30" in s.cli.startup, s.cli.startup)
        out["...the running config wasn't touched"] = (s.cli.running == CONFIG and s.cli.saves == 0 and not any("configure" in c for c in s.cli.commands), "")
        out["...and the file with the passwords is gone from the flash"] = (s.cli.flash == {}, s.cli.flash)
        folder = M.save_move(webapp.MOVES_DIR / "unit", s.row, s.facts, form(), s.plan, "netops")
        _f, move = M.load_move(webapp.MOVES_DIR / "unit", folder.name)
        out["the saved move has no password"] = (not any(x in (folder / "move.json").read_text(encoding="utf-8") for x in SECRETS), "")
        ready = C.ready_one(s.row, LOGIN, 20, move)
        out["still ready"] = (ready["state"] == "ran" and not ready["notes"], ready)
        s.cli.running = CONFIG.replace("name Lab", "name Lab2")
        out["...says when the running config changed since"] = (bool(C.ready_one(s.row, LOGIN, 20, move)["notes"]), "")
        s.cli.startup = s.cli.running
        gone = C.ready_one(s.row, LOGIN, 20, move)
        out["somebody saved the config: not ready"] = (gone["state"] == "problem" and "NOT READY" in gone["detail"], gone)
        s.cli.startup = "x"
        undo = C.undo_one(s.row, LOGIN, 20, move)
        out["undo: its startup config is its running config"] = (undo["state"] == "undone" and s.cli.startup == s.cli.running, undo)
        s.cli.running = "\n".join(s.plan["lines"]).replace("^C", "\x03") + "\n"
        s.cli.hostname = "NEW-SW"
        again = C.undo_one(s.row, LOGIN, 20, move)
        out["undo after it moved sends nothing"] = (again["state"] == "problem" and s.cli.saves == 1, again)
        s.cli.ping_ok = {"10.9.0.1"}
        s.cli.outputs = dict(OUTPUTS, **{"show vlan brief": "1    default active\n30   Staff active\n45   NewLab active\n60   Cameras active\n199  Mgmt active\n"})
        moved = M.check_one(dict(s.row, name="NEW-SW"), LOGIN, 20, move)
        out["after the move: all good"] = (moved["state"] == "ran" and all(c["ok"] for c in moved["checks"]) and not moved["notes"], moved)
        out["...and no line is missing"] = (moved["_after"]["missing"] == moved["_after"]["extra"] == [], moved["_after"])
        whole = s.cli.running
        s.cli.running = whole.replace(" switchport voice vlan 45\n", "").replace("line vty 0 15", "ip http server\nline vty 0 15")
        lost = M.check_one(dict(s.row, name="NEW-SW"), LOGIN, 20, move)
        out["after the move: a line the switch didn't take"] = (lost["state"] == "ran" and "1 line " in str(lost["notes"]) and lost["_after"]["missing"] ==
            [{"section": "interface GigabitEthernet1/0/1", "line": "switchport voice vlan 45"}] and [e["line"] for e in lost["_after"]["extra"]] == ["ip http server"], lost)
        s.cli.running = whole.replace("31312F30", "AAAAAAAA")
        out["a new certificate isn't a missing line"] = (M.check_one(dict(s.row, name="NEW-SW"), LOGIN, 20, move)["_after"]["missing"] == [], "")
        s.cli.running = whole
        out["a move saved before this can still be checked"] = (M.check_one(dict(s.row, name="NEW-SW"), LOGIN, 20, {k: v for k, v in move.items() if k != "lines"})["state"] == "ran", "")
        s.cli.ping_ok, s.cli.outputs = set(), OUTPUTS
        moved = M.check_one(dict(s.row, name="NEW-SW"), LOGIN, 20, move)
        out["after the move: no gateway and missing VLANs are found"] = (moved["state"] == "problem" and [c["ok"] for c in moved["checks"]] == [True, True, False, False, True], moved)

    def garbled():
        s = Pretend(garble="Staff")
        r = s.prepare()
        out["...and says which line"] = ("Didn't come out: name Staff" in str(r["notes"]), r["notes"])
        out["the file comes out wrong: it's not used, and deleted"] = (r["state"] == "problem" and "wasn't used" in r["detail"] and s.cli.startup == CONFIG
                                                                       and not s.cli.flash and not any(c.startswith("copy") for c in s.cli.commands), r["detail"])

    def bad_copy():
        s = Pretend(after_copy=lambda text: text[:400])
        r = s.prepare()
        out["...and says what was wrong"] = ("partway" in str(r["notes"]), r)
        out["the startup config comes out wrong: put back"] = (r["state"] == "problem" and "back to how it was" in r["detail"] and s.cli.startup == CONFIG, r["detail"])

    def dropped():
        s = Pretend(drop_on="copy flash:pa-move.cfg startup-config")
        r = s.prepare()
        out["the line drops while copying: says not to unplug it, and keeps the move"] = (r["state"] == "problem" and "DON'T RESTART" in r["detail"] and r.get("_unsure"), r)

    def changed():
        s = Pretend()
        s.read = M.read_one(s.row, LOGIN, 20)
        s.cli.running = CONFIG.replace("name Lab", "name Other")
        r = C.prepare_one(s.row, LOGIN, 20, s.read["_facts"], M.build(s.read["_facts"], form()))
        out["the config changed since it was read: nothing is sent"] = (r["state"] == "problem" and s.cli.startup == CONFIG and s.cli.commands.count("tclsh") == 1, r["detail"])

    def no_tcl():
        s = Pretend(tcl=False)
        out["no tclsh is seen while reading"] = (M.read_one(s.row, LOGIN, 20)["facts"]["tcl"] is False, "")

    def guarded(fn):
        try:
            fn()
        except Exception as exc:                               # noqa: BLE001
            out[f"{fn.__name__} crashed"] = (False, repr(exc))
    print("\nOn a pretend switch")
    threads = [threading.Thread(target=guarded, args=(fn,)) for fn in (good, garbled, bad_copy, dropped, changed, no_tcl)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for label, (fine, detail) in out.items():
        results.append(check(label, fine, detail))
    return all(results) and check("every pretend switch was tried", len(results) == 24, len(results))


def through_the_app():
    ok = True
    print("\nThrough the app")
    s, dell = Pretend(), {"address": "10.0.0.8", "type": "dell_powerconnect", "protocol": "telnet", "building": "", "location": "", "name": "DELL"}
    webapp.save_switches([s.row, dell])
    M.answers = lambda ip: ip == "10.9.0.77"
    address = s.row["address"]
    ok &= check("a Dell is refused", "Catalyst" in str(T.post("/api/move/read", dict(T.LOGIN, address="10.0.0.8")).get_json()))
    ok &= check("review before reading is refused", T.post("/api/move/review", {"address": address, "form": FORM}).status_code == 400)
    job = T.run("/api/move/read", {"address": address})
    ok &= check("read", T.states(job) == {"OLD-SW": "ran"} and not any(x in str(job) for x in SECRETS), job)
    ok &= check("a look isn't kept in Config change's runs", T.get("/api/config/runs").get_json()["total"] == 0)
    r = T.post("/api/move/review", {"address": address, "form": FORM}).get_json()
    ok &= check("review", r["ok"] and not r["stops"] and r["added"] and not any(x in str(r) for x in SECRETS), r)
    r = T.post("/api/move/review", {"address": address, "form": dict(FORM, ip="10.9.0.77")}).get_json()
    ok &= check("an address something answers at is stopped", "already answers" in str(r["stops"]), r)
    r = T.post("/api/move/review", {"address": address, "form": dict(FORM, ip="10.0.0.8", mask="255.0.0.0")}).get_json()
    ok &= check("an address on the switch list is stopped", "on your switch list, as DELL" in str(r["stops"]), r)
    bad = T.post("/api/move/prepare", dict(T.LOGIN, address=address, form=dict(FORM, ip="10.9.0.77"), confirm=True))
    ok &= check("...by prepare too", bad.status_code == 400 and s.cli.startup == CONFIG)
    ok &= check("prepare needs confirm", T.post("/api/move/prepare", dict(T.LOGIN, address=address, form=FORM)).status_code == 400 and s.cli.startup == CONFIG)
    job = T.run("/api/move/prepare", {"address": address, "form": FORM, "confirm": True})
    ok &= check("prepared", T.states(job) == {"OLD-SW": "prepared"} and "hostname NEW-SW" in s.cli.startup, job)
    runs = T.get("/api/move/runs").get_json()["runs"]
    ok &= check("it's in the prepared moves, and in Config change's runs", len(runs) == 1 and runs[0]["status"] == "prepared"
                and T.get("/api/config/runs").get_json()["total"] == 1, runs)
    saved = "\n".join(p.read_text(encoding="utf-8") for p in webapp.DATA_DIR.rglob("*") if p.is_file())
    ok &= check("nothing saved on the PC has a password", not any(x in saved for x in SECRETS + ("sw-pass",)))
    run = {"run": runs[0]["run"]}
    report, label = f"/move/report/{run['run']}", 'id="label"'
    ok &= check("pages that can save know it's waiting", [w["old_name"] for w in T.get("/api/move/runs").get_json()["waiting"]] == ["OLD-SW"]
                and all("moving.js" in T.get(p).get_data(as_text=True) and 'id="moving"' in T.get(p).get_data(as_text=True) for p in ("/config",)))
    page = T.get(report).get_data(as_text=True)
    ok &= check("the report: the label, before and after, no password", label in page and "hostname OLD-SW" in page and "hostname NEW-SW" in page
                and "interface Vlan99" in page and not any(x in page for x in SECRETS), page)
    ok &= check("...and what's left to do by hand", "Addresses from the old building" in page and "SSH keys" in page and "Not known yet" in page
                and page.count("permit 127.0.0.0") == 1, page)
    ok &= check("a report that isn't there", T.get("/move/report/20200101-000000").status_code == 404 and T.get("/move/report/..").status_code == 404)
    ok &= check("still ready?", T.states(T.run("/api/move/ready", run)) == {"OLD-SW": "ran"})
    ok &= check("undo needs confirm", T.post("/api/move/undo", dict(T.LOGIN, **run)).status_code == 400 and s.cli.saves == 0)
    ok &= check("undo", T.states(T.run("/api/move/undo", dict(run, confirm=True))) == {"OLD-SW": "undone"} and s.cli.startup == CONFIG)
    ok &= check("...and the move says so", T.get("/api/move/runs").get_json()["runs"][0]["status"] == "undone")
    ok &= check("...so the label is gone", T.get("/api/move/runs").get_json()["waiting"] == [] and label not in T.get(report).get_data(as_text=True)
                and "Undone" in T.get(report).get_data(as_text=True))
    folder, move = M.load_move(webapp.MOVES_DIR, run["run"])
    M.write_move(folder, dict(move, status="prepared", old_address=address, ip="127.0.0.1"))
    s.cli.running, s.cli.hostname, s.cli.ping_ok = CONFIG.replace("OLD-SW", "NEW-SW"), "NEW-SW", {"10.9.0.1"}
    s.cli.outputs = dict(OUTPUTS, **{"show vlan brief": "1    default active\n30   Staff active\n45   NewLab active\n60   Cameras active\n199  Mgmt active\n"})
    ok &= check("a good check after the move takes the label off too", T.states(T.run("/api/move/check", run)) == {"NEW-SW": "ran"}
                and T.get("/api/move/runs").get_json()["waiting"] == [] and "Moved." in T.get(report).get_data(as_text=True))
    ok &= check("...and the check's comparison is kept for the report", "Not known yet" not in T.get(report).get_data(as_text=True)
                and M.load_move(webapp.MOVES_DIR, run["run"])[1]["after"]["missing"])
    M.write_move(folder, dict(move, status="moved", after={"when": "2026-12-29 10:00", "missing": [{"section": "interface Vlan199", "line": "ip helper-address 10.1.1.1"}], "extra": []}))
    ok &= check("the report lists the lines it didn't take", "1 missing" in T.get(report).get_data(as_text=True) and "ip helper-address 10.1.1.1" in T.get(report).get_data(as_text=True))
    M.write_move(folder, {k: v for k, v in move.items() if k not in ("manual", "lines", "changes")})
    ok &= check("a move from before this still opens", "prepared before the app kept this list" in T.get(report).get_data(as_text=True))
    M.write_move(folder, move)
    ok &= check("the switch list gets the new address, name and place", T.post("/api/move/list", run).get_json()["ok"]
                and webapp.load_switches()[0] == dict(s.row, address="10.9.0.5:" + address.split(":")[1], name="NEW-SW", location="New building", building="N"),
                webapp.load_switches())
    ok &= check("a made-up move or step", T.post("/api/move/ready", dict(T.LOGIN, run="../x")).status_code == 404 and T.post("/api/move/zap", run).status_code == 404)
    ok &= check("another website can't start it", T.client.post("/api/move/undo", data="x", headers=T.HOST).status_code == 415
                and T.client.post("/api/move/undo", json=run, headers={"Host": "evil.example"}).status_code == 403)
    ok &= check("a move can be deleted", T.post("/api/saved/delete", {"kind": "moves", "name": run["run"]}).status_code == 200
                and T.get("/api/move/runs").get_json()["total"] == 0)
    ok &= check("the page opens", "Move a switch" in T.get("/move").get_data(as_text=True))
    return ok


def syntax():
    src = Path(webapp.__file__).resolve().parent / "moveswitch.py"
    ast.parse(src.read_text(encoding="utf-8"), feature_version=(3, 9))
    return check("runs on Python 3.9", True)


def main():
    if len(sys.argv) > 1:                            # the part through the app, started below
        return through_the_app()
    child = subprocess.Popen([sys.executable, "-X", "utf8", __file__, "app"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             encoding="utf-8", env=dict(os.environ, PA_DATA_DIR=tempfile.mkdtemp(prefix="pa-move-app-")))
    results = [planning(), typing(), on_a_switch(), syntax()]
    print(child.communicate()[0], end="")
    results.append(child.returncode == 0)
    print("\nALL PASSED" if all(results) else "\nSOME CHECKS FAILED")
    return all(results)


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
