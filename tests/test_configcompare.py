"""
Config change's Compare tool: the differences between two configs, and full runs through the web app on pretend
switches.

    python tests/test_configcompare.py
"""

import ast
import json
import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("PA_DATA_DIR", tempfile.mkdtemp(prefix="pa-compare-test-"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_configchange as T  # noqa: E402  (the pretend switches and helpers)
import configchange as C  # noqa: E402
import configcompare as M  # noqa: E402

check = T.check
REF = """
hostname REF
username admin privilege 15 secret 9 $9$aaaaaaaaaaaaaa
snmp-server community Plain1 RO SNMP-Access
snmp-server location B Building
crypto pki certificate chain TP-self-signed-111
 certificate self-signed 01
  30820229 30820192
!
vlan 20
 name Staff
!
ip access-list standard SNMP-Access
 10 permit 10.0.5.0 0.0.0.255
 20 permit 10.0.6.0 0.0.0.255
 30 deny any
!
interface Vlan1
 ip address 10.0.1.1 255.255.255.0
 no ip redirects
!
interface GigabitEthernet1/0/1
 switchport access vlan 20
!
interface GigabitEthernet1/0/2
 switchport access vlan 20
!
interface GigabitEthernet1/0/3
 switchport access vlan 20
!
ip http server
"""
TWIN = (REF.replace("hostname REF", "hostname OTHER").replace("aaaaaaaaaaaaaa", "bbbbbbbbbbbbbb").replace("B Building", "E Building")
        .replace("30820229", "30820444").replace("signed-111", "signed-222").replace("10.0.1.1 ", "10.0.1.2 "))


def diff(a, b, vendor="cisco_ios", section=""):
    return M.differences(M.within(C.entries(a, vendor), section), M.within(C.entries(b, vendor), section))


def lines(group):
    return [x["line"] for x in group["missing"]], [x["line"] for x in group["extra"]]


def logic():
    ok = True
    print("\nWhat's different")
    d = diff(REF, REF)
    ok &= check("the same config: nothing at all", M.summary(d) == ("same", ""), d)
    d = diff(REF, TWIN)
    state, said = M.summary(d)
    ok &= check("only name, address, location, certificate and scrambled password: still the same, and it says so",
                state == "same" and "every switch" in said and lines(d["settings"]) == ([], []) and not d["ports"], d)
    ok &= check("...but they're listed, not hidden", len(d["expected"]["missing"]) >= 5
                and any("can't tell" in t for t in lines(d["expected"])[0]), d["expected"])
    d = diff(REF, REF.replace("ip http server\n", "ip ssh version 2\n").replace(" name Staff\n", ""))
    ok &= check("missing and extra lines, with their section", lines(d["settings"]) == (["name Staff", "ip http server"], ["ip ssh version 2"])
                and d["settings"]["missing"][0]["section"] == "vlan 20" and M.summary(d)
                == ("differs", "2 lines missing, 1 extra line."), (d, M.summary(d)))
    d = diff(REF, REF.replace("Plain1", "Plain2"))
    ok &= check("another SNMP community is a real difference, and neither is shown", M.summary(d)[0] == "differs"
                and "not the same one" in lines(d["settings"])[0][0] and "Plain" not in json.dumps(d), d)
    d = diff(REF, REF.replace("no ip redirects", "ip redirects"))
    ok &= check("a VLAN interface's settings are settings", lines(d["settings"]) == (["no ip redirects"], ["ip redirects"]))
    d = diff(REF, REF.replace("10 permit", "5 permit").replace("20 permit", "15 permit"))
    ok &= check("an access list's numbers don't matter", M.summary(d) == ("same", ""), d)
    d = diff(REF, REF.replace(" 20 permit 10.0.6.0 0.0.0.255\n 30 deny any", " 20 deny any\n 30 permit 10.0.6.0 0.0.0.255"))
    ok &= check("its order does", d["order"] == ["ip access-list standard SNMP-Access"] and "another order" in M.summary(d)[1], d)
    d = diff(REF, REF.replace("Gi", "Gi").replace("/2\n switchport access vlan 20", "/2\n switchport access vlan 30")
             .replace("/3\n switchport access vlan 20", "/3\n switchport access vlan 30"))
    ok &= check("ports with the same difference are listed together", d["ports"] == [
        {"ports": ["Gi1/0/2", "Gi1/0/3"], "kind": "lines", "missing": ["switchport access vlan 20"],
         "extra": ["switchport access vlan 30"]}] and M.summary(d) == ("differs", "Only the ports differ: 2 ports set up differently."), d)
    shorter = REF[:REF.index("interface GigabitEthernet1/0/3")] + "ip http server\n"
    d = diff(REF, shorter)
    ok &= check("a port only one of them has", d["ports"] == [{"ports": ["Gi1/0/3"], "kind": "missing", "missing": [], "extra": []}], d["ports"])
    ok &= check("...and the other way around", diff(shorter, REF)["ports"][0]["kind"] == "extra")
    d = diff(REF, REF.replace("10.0.6.0", "10.0.7.0").replace("http", "https"), section="ip access-list standard SNMP-Access")
    ok &= check("only one section", lines(d["settings"]) == (["permit 10.0.6.0 0.0.0.255"], ["permit 10.0.7.0 0.0.0.255"]), d)
    d = diff("vlan 5\nvlan 5\nx", "vlan 5\nx")
    ok &= check("a line there twice counts twice", lines(d["settings"]) == (["vlan 5"], []))
    dell = "interface ethernet g1\ndescription a\nexit\nip ssh server\n"
    ok &= check("Dell ports", diff(dell, dell.replace("description a", "description b"), "dell_powerconnect")["ports"][0]["kind"] == "lines")
    return ok


def runs():
    ok = True
    lab = T.Lab()
    ref = lab.add("REF", REF)
    lab.add("TWIN", TWIN)
    off = lab.add("OFF", REF.replace("ip http server", "ip ssh version 2").replace("Plain1", "Plain2"))
    dell = lab.add("DELL", "vlan database\nexit\nip ssh server\n", vendor="dell_powerconnect")
    lab.add("WRONGPW", REF, password="another-password")
    lab.save()
    path = "/api/config/compare"
    try:
        print("\nFull runs")
        everyone = lab.at("REF", "TWIN", "OFF", "DELL", "WRONGPW")
        job = T.run(path, {"reference": lab.at("REF")[0], "addresses": everyone})
        ok &= check("same, different, another type, couldn't log in; the reference isn't compared with itself", T.states(job)
                    == {"TWIN": "same", "OFF": "differs", "DELL": "othertype", "WRONGPW": "unreachable"}, job.get("by") or job)
        ok &= check("what's different on it", lines(job["by"]["OFF"]["diff"]["settings"])[1][-1] == "ip ssh version 2")
        ok &= check("the other type wasn't logged into", dell.commands == [])
        typed = [c for s in (ref, off) for c in s.commands]
        ok &= check("nothing was changed or saved on a switch", not {"configure terminal", "write memory"} & set(typed)
                    and not ref.saves and not off.saves)
        job = T.run(path, {"reference": lab.at("REF")[0], "addresses": lab.at("OFF"), "section": "ip access-list standard SNMP-Access"})
        ok &= check("one section: the same", T.states(job) == {"OFF": "same"}, job)
        n = len(off.commands)
        job = T.run(path, {"reference": lab.at("REF")[0], "addresses": lab.at("OFF"), "section": "ip access-list standard Nope"})
        ok &= check("a section the reference doesn't have stops it, with why", job["state"] == "failed"
                    and "has no section" in job["lines"][-1]["msg"] and len(off.commands) == n, job)
        job = T.run(path, {"reference": lab.at("WRONGPW")[0], "addresses": lab.at("OFF")})
        ok &= check("the reference can't be read: no other switch is tried", job["state"] == "failed"
                    and "reference switch, WRONGPW" in job["lines"][-1]["msg"] and len(off.commands) == n, job)
        bad = T.run(path, {"addresses": lab.at("OFF")})
        ok &= check("no reference picked", bad["problems"] == ["Pick the reference switch."], bad)
        bad = T.run(path, {"reference": lab.at("REF")[0], "addresses": lab.at("REF")})
        ok &= check("only the reference ticked", "besides the reference" in str(bad), bad)
        bad = T.post(path, {"reference": lab.at("REF")[0], "addresses": lab.at("OFF")}).get_json()
        ok &= check("no password", bad["problems"] == ["Enter the password."], bad)
        ok &= check("another site can't use it", T.client.post(path, json={}, headers={"Host": "evil.example"}).status_code == 403)
        saved = [r for r in T.get("/api/config/runs").get_json()["runs"] if r["kind"] == "compare"]
        got = T.get(f"/api/config/runs/{saved[-1]['run']}").get_json()
        ok &= check("saved under Earlier runs", len(saved) == 2 and saved[-1]["reference"] == "REF" and len(got["results"]) == 4, saved)
        text = T.saved_text()
        ok &= check("no password or community in it", "sw-pass" not in text and "Plain" not in text and "$9$" not in text)
    finally:
        lab.close()
    return ok


if __name__ == "__main__":
    ast.parse((T.ROOT / "src/configcompare.py").read_text(encoding="utf-8"), feature_version=(3, 9))
    results = [logic(), runs()]
    print("\nALL PASSED" if all(results) else "\nSOME CHECKS FAILED")
    sys.exit(0 if all(results) else 1)
