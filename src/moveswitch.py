"""
Move a switch: get a Catalyst ready for another building, without cutting off the login that does it.

The switch keeps running as it is. What changes is its startup config, the file it loads the next time it's powered on:
new management address and gateway, new VLAN numbers, a new name. Unplug it, move it, and it comes up as the new one.

This file only works things out: what a switch looks like now (read_one), what the new config is (build) and whether it
came up right (check_one). Everything that changes a switch is in configchange.py (prepare_one, undo_one).

  * The whole config is needed, since the copy replaces the whole file. It has passwords in it, so it stays in memory
    (`_text`); everything shown or saved is masked.
  * VLANs are in the startup config only on a switch in VTP transparent mode. In any other mode the switch takes them
    from vlan.dat and ignores ours, so build() stops there. Transparent also can't overwrite other switches' VLANs.

A prepared move is saved in data/moves/<date-time>/: move.json (what was asked, the changes with secrets masked, and
fingerprints of the prepared startup config and the running config) and run.json (a summary).
"""

import hashlib
import ipaddress
import json
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

import analyzer
import configchange as cc
import lldp
import portcopy
import portdocs
import switches as sw
from server.store import mask_secrets

COMMANDS = {"vtp": "show vtp status", "vlans": "show vlan brief", "version": "show version", "flash": "dir flash:",
            "status": "show interfaces status", "descriptions": "show interfaces description",
            "cdp": "show cdp neighbors detail", "lldp": "show lldp neighbors detail"}
_LIST = r"\d+(?:-\d+)?(?:\s*,\s*\d+(?:-\d+)?)*"
_VLANS = re.compile(rf"(?i)(\b(?:vlan|vlan-list)\s+(?:configuration\s+|add\s+|remove\s+|except\s+)?)({_LIST})(?![\w./])")
_SVI = re.compile(r"(?i)\b(vlan)(\d+)\b")
_TEXT = re.compile(r"(?i)^\s*(?:description|name|remark|hostname|snmp-server\s+(?:location|contact)|\d+\s+remark)\b")   # words, not settings
_STICKY = re.compile(r"(?i)^\s*switchport\s+port-security\s+mac-address\s+(?:sticky\s+)?[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}")
_HEAD = re.compile(r"(?i)^(?:building configuration|current configuration|using \d+ out of)")
_IP = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_DEFAULT_ROUTE = re.compile(r"(?i)^(ip default-gateway\s+|ip route 0\.0\.0\.0 0\.0\.0\.0\s+)(\d+\.\d+\.\d+\.\d+)(.*)$")


# ---------------------------------------------------------------------------
# A config as text
# ---------------------------------------------------------------------------
def config_lines(text):
    """The config's own lines, without what the switch prints around it. ValueError when it didn't all come."""
    lines = [ln.rstrip() for ln in text.replace("\r", "").replace("\x03", "^C").split("\n")]
    while lines and (not lines[0].strip() or _HEAD.match(lines[0]) or lines[0].startswith("!")):
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    if len(lines) < 4 or lines[-1].strip() != "end":
        raise ValueError("The whole config didn't come (its last line isn't \"end\"), so it can't be used. Read it again.")
    return lines


def plain(lines):
    """Lines to compare: no comments, blank lines or spacing, and no clock line that changes by itself."""
    out = [" ".join(ln.replace("\x03", "^C").split()) for ln in lines]
    return [ln for ln in out if ln and not ln.startswith("!") and not re.match(r"(?i)ntp clock-period", ln)]


def loose(lines):
    """plain(), for a running config next to a startup one: the switch prints a certificate's text in the first, and
    in the second often only the name of the file it's in."""
    out, chain = [], False
    for ln in plain(lines):
        if re.match(r"(?i)crypto pki certificate chain ", ln):
            chain = True
        elif chain and (re.fullmatch(r"[0-9A-Fa-f ]{8,}|quit", ln)):
            continue
        elif chain and re.match(r"(?i)certificate ", ln):
            ln = re.sub(r"\s+nvram:\S+$", "", ln)
        else:
            chain = False
        out.append(ln)
    return out


def fingerprint(lines):
    return hashlib.sha256("\n".join(plain(lines)).encode("utf-8")).hexdigest()


def sections(lines):
    """[(line, the section it's in or '', is it a banner's text)]."""
    out, head, until = [], "", None
    for ln in lines:
        if until is not None:
            out.append((ln, "", True))
            if until in ln:
                until = None
            continue
        m = cc._BANNER.match(ln)
        if m:
            out.append((ln, "", True))
            if m.group(1) not in m.group(2):
                until = m.group(1)
            continue
        if ln and not ln.startswith(" ") and ln != "!":
            head = ln.strip()
            out.append((ln, "", False))
        else:
            out.append((ln, head if ln.startswith(" ") else "", False))
    return out


def _numbers(text):
    out = []
    for part in text.replace(" ", "").split(","):
        first, _, last = part.partition("-")
        out += range(int(first), int(last or first) + 1)
    return out


def _ranges(ids):
    ids, out = sorted(set(ids)), []
    for n in ids:
        if out and out[-1][1] == n - 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return ",".join(str(a) if a == b else f"{a},{b}" if b == a + 1 else f"{a}-{b}" for a, b in out)


def _renumber(line, new):
    """The line with its VLAN numbers changed, all at once (20 -> 30 and 30 -> 40 don't run into each other). A range
    with other VLANs in it (1-4094) stays whole, and the new numbers are added when they aren't in it."""
    def many(m):
        if all(new.get(n, n) == n for n in _numbers(m.group(2))):
            return m.group(0)                                # as it was, spelling and all
        out = set()
        for part in m.group(2).split(","):
            ids = _numbers(part)
            if not all(n in new for n in ids):
                out.update(ids)
            out.update(new[n] for n in ids if n in new)
        return m.group(1) + _ranges(out)
    return _VLANS.sub(many, line)


def _inside(lines, header):
    return [ln.strip() for ln, head, banner in sections(lines) if not banner and head.lower() == header.lower()]


def _svi(line, new):
    return _SVI.sub(lambda m: m.group(1) + str(new.get(int(m.group(2)), int(m.group(2)))), line)


def came_out_wrong(want, text, most=5):
    """What to say about a copy that isn't the config that was sent: which lines, secrets masked."""
    try:
        got = plain(config_lines(text))
    except ValueError:
        return ["The end of it is missing, so the switch stopped writing partway."]
    lost, odd = list((Counter(want) - Counter(got)).elements()), list((Counter(got) - Counter(want)).elements())
    out = [f"Didn't come out: {mask_secrets(ln)[:160]}" for ln in lost[:most]] + [f"Came out instead: {mask_secrets(ln)[:160]}" for ln in odd[:most]]
    more = len(lost[most:]) + len(odd[most:])
    return (out or ["The lines are in another order."]) + ([f"...and {more} more."] if more else [])


# ---------------------------------------------------------------------------
# What a switch looks like now
# ---------------------------------------------------------------------------
def _field(pattern, text):
    m = re.search(pattern, text or "")
    return m.group(1).strip() if m else ""


def facts_from(switch, text, startup, outputs, tcl):
    """What the page and build() need. `_text` is the running config with its passwords: memory only."""
    lines = config_lines(text)
    secs = sections(lines)
    top = [ln.strip() for ln, head, banner in secs if not banner and not ln.startswith(" ")]
    addresses = []
    for ln, head, banner in secs:
        m = re.match(r"(?i)^\s+ip address (\d\S+) (\d\S+)$", ln)
        if m and not banner and head.lower().startswith("interface "):
            addresses.append({"where": head.split(None, 1)[1], "ip": m.group(1), "mask": m.group(2)})
    host = switch["address"].split(":")[0]
    mine = [a for a in addresses if a["ip"] == host] or (addresses if len(addresses) == 1 else [])
    gateways = list(dict.fromkeys(m.group(2) for m in map(_DEFAULT_ROUTE.match, top) if m))
    vlans = [{"id": int(i), "name": n} for i, n in re.findall(r"(?m)^(\d{1,4})\s+(\S+)\s", outputs["vlans"]) if int(i) not in range(1002, 1006)]
    used = {}
    for ln, head, banner in secs:
        m = re.match(r"(?i)^\s+switchport (?:access|voice) vlan (\d+)$", ln)
        if m and not banner:
            used[int(m.group(1))] = used.get(int(m.group(1)), 0) + 1
    for v in vlans:
        v["ports"] = used.get(v["id"], 0)
    ports = [p for p in lldp.document(switch, outputs)["ports"]]
    trunks = []
    for p in ports:
        heard = next((n for n in p["neighbors"] if n["kind"] == "network"), None)
        header = (portcopy.find_port(portcopy.headers(cc.entries(text)), p["port"]) or [""])[0]
        conf = _inside(lines, header) if header else []
        if heard or p["vlan"] == "trunk" or "switchport mode trunk" in [c.lower() for c in conf]:
            trunks.append({"port": p["port"], "header": header, "status": p["status"], "heard": heard["name"] if heard else ""})
    startup_ok = True
    try:
        startup_ok = loose(config_lines(startup)) == loose(lines)
    except ValueError:
        startup_ok = False
    register = _field(r"(?i)configuration register is (0x[0-9a-f]+)", outputs["version"])
    free = _field(r"(?i)\((\d+) bytes free\)", outputs["flash"])
    return {"address": switch["address"], "name": switch.get("name") or "", "protocol": switch["protocol"],
            "hostname": next((t.split(None, 1)[1] for t in top if t.lower().startswith("hostname ")), ""),
            "location": next((t.split(None, 2)[2] for t in top if t.lower().startswith("snmp-server location ")), ""),
            "model": _field(r"(?im)^cisco (WS-\S+|C9\S+)", outputs["version"]) or _field(r"(?im)^model number\s*:\s*(\S+)", outputs["version"]),
            "management": mine[0] if len(mine) == 1 else None, "addresses": addresses, "gateways": gateways,
            "vlans": vlans, "uplinks": sorted(trunks, key=lambda t: (not t["heard"], analyzer.port_key(t["port"]))),
            "vtp": {"mode": _field(r"(?im)^\s*VTP Operating Mode\s*:\s*(.+?)\s*$", outputs["vtp"]).lower(),
                    "domain": _field(r"(?im)^\s*VTP Domain Name\s*:[ \t]*(.*?)\s*$", outputs["vtp"]),
                    "in_config": any(re.match(r"(?i)^vtp mode transparent$", t) for t in top)},
            "register": register, "free": int(free) if free else None, "tcl": tcl, "saved": startup_ok,
            "ports": [{k: p[k] for k in ("port", "status", "vlan")} for p in ports],
            "sticky": sum(bool(_STICKY.match(ln)) and not b for ln, _h, b in secs), "_text": text}


def read_one(switch, login, timeout):
    """Look at one switch. Never raises, never changes anything."""
    if switch["type"] != "cisco_ios":
        return cc._result(switch, "othertype", "This works on Cisco Catalyst switches only, so far.")
    try:
        conn = cc._connect(switch, login, timeout)
    except Exception as exc:                                   # noqa: BLE001
        return cc._result(switch, "unreachable", sw.friendly_error(exc))
    try:
        text, _ents = cc.read_config(conn, "cisco_ios")
        startup = conn.send_command("show startup-config", read_timeout=cc.CONFIG_TIMEOUT)
        outputs = {}
        for key, command in COMMANDS.items():
            out = conn.send_command(command, read_timeout=cc.CONFIG_TIMEOUT)
            outputs[key] = "" if cc.refused(out[:400]) else out
        tcl = cc.has_tcl(conn)
        facts = facts_from(switch, text, startup, outputs, tcl)
    except Exception as exc:                                   # noqa: BLE001
        return cc._result(switch, "problem", str(exc) if isinstance(exc, ValueError) else sw.friendly_error(exc))
    finally:
        cc._close(conn)
    r = cc._result(switch, "ran", "", facts={k: v for k, v in facts.items() if not k.startswith("_")})
    r["_facts"] = facts
    return r


# ---------------------------------------------------------------------------
# The new config
# ---------------------------------------------------------------------------
def clean_form(form):
    """What was typed -> (values, problems)."""
    form = form if isinstance(form, dict) else {}
    out, bad = {}, []

    def ip(key, label):
        value = str(form.get(key) or "").strip()
        try:
            return str(ipaddress.IPv4Address(value))
        except ValueError:
            bad.append(f"{label}: {value[:40]!r} isn't an IP address." if value else f"Type the {label.lower()}.")
            return ""
    out["ip"], out["gateway"] = ip("ip", "New IP address"), ip("gateway", "New gateway")
    out["mask"] = ip("mask", "New subnet mask")
    try:
        net = ipaddress.IPv4Interface(f"{out['ip']}/{out['mask']}").network if out["ip"] and out["mask"] else None
        if net and str(net.netmask) != out["mask"]:
            raise ValueError                                  # 0.0.0.255 is taken as a wildcard: not what's meant
    except ValueError:
        net = None
        bad.append(f"{out['mask']} isn't a subnet mask. Type one like 255.255.255.0.")
    if net and out["gateway"]:
        edges = {net.network_address, net.broadcast_address} if net.prefixlen < 31 else set()
        for key, label in (("ip", "The new IP address"), ("gateway", "The new gateway")):
            address = ipaddress.IPv4Address(out[key])
            if address not in net:
                bad.append(f"{label} {address} isn't in the subnet {net}, so the switch couldn't be reached.")
            elif address in edges:
                bad.append(f"{label} {address} is the subnet's own first or last address. Pick another.")
        if out["ip"] == out["gateway"]:
            bad.append("The new IP address and the gateway are the same.")
    out["hostname"] = str(form.get("hostname") or "").strip()
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,62}", out["hostname"]):
        bad.append("The name starts with a letter and has only letters, numbers, - and _.")
    out["location"] = " ".join(str(form.get("location") or "").split())
    if len(out["location"]) > 200 or not re.fullmatch(r"[\x20-\x7e]*", out["location"]) or re.search(r'[?"\\]', out["location"]):
        bad.append("The location can't have ?, quotes or accents in it.")
    out["building"] = " ".join(str(form.get("building") or "").split())[:80]
    out["uplink"] = str(form.get("uplink") or "")
    out["drop_sticky"] = form.get("drop_sticky") is not False

    def vlan(value, label):
        text = str(value if value is not None else "").strip()
        if text.isdigit() and 1 <= int(text) <= 4094 and int(text) not in range(1002, 1006):
            return int(text)
        bad.append(f"{label}: {text[:20]!r} isn't a VLAN number (1-1001 or 1006-4094).")
        return 0
    out["management_vlan"] = vlan(form.get("management_vlan"), "Management VLAN")
    out["vlans"] = []
    for row in form.get("vlans") if isinstance(form.get("vlans"), list) else []:
        old, new = (str(row.get(k) if row.get(k) is not None else "").strip() for k in ("old", "new")) if isinstance(row, dict) else ("", "")
        if not new:
            continue
        name = str(row.get("name") or "").strip()
        if name and not re.fullmatch(r"[A-Za-z0-9_./&-]{1,32}", name):
            bad.append(f"VLAN {new[:10]}: a VLAN name is up to 32 letters, numbers, - and _, with no spaces.")
        item = {"old": vlan(old, "Old VLAN") if old else 0, "new": vlan(new, "New VLAN"), "name": name}
        if item["old"] == 1 and item["new"] != 1:
            bad.append("VLAN 1 can't be matched to another: ports in it don't say so in the config. Give those ports a VLAN first.")
        out["vlans"].append(item)
    news = [v["new"] for v in out["vlans"] if v["new"]]
    twice = sorted({n for n in news if news.count(n) > 1})
    if twice:
        bad.append(f"VLAN {', '.join(map(str, twice))} is the new number for more than one VLAN.")
    return out, list(dict.fromkeys(bad))


def new_lines(facts, form):
    """(the switch's config with the changes in it, the changes: [{"what", "section", "before", "after"}], secrets
    masked). "before" is "" for a line that's added, "after" for one that's left out."""
    lines = config_lines(facts["_text"])
    number = {v["old"]: v["new"] for v in form["vlans"] if v["old"]}
    names = {v["new"]: v["name"] for v in form["vlans"] if v["name"]}
    here = facts["management"]
    m = re.match(r"(?i)^vlan\s*(\d+)$", here["where"])
    svis = dict(number)
    if m:
        svis[int(m.group(1))] = form["management_vlan"]      # its interface can move even when VLAN 1 can't be matched
    out, named, head, changes = [], set(), "", []

    def note(what, section, before, after):
        before, after = before.strip(), after.strip()
        if before != after:
            changes.append({"what": what, "section": mask_secrets(section), "before": mask_secrets(before), "after": mask_secrets(after)})
    for ln, section, banner in sections(lines):
        if banner:
            out.append(ln)
            continue
        text, what = ln.strip(), ""
        if not ln.startswith(" "):
            head = text
        if form["drop_sticky"] and _STICKY.match(ln):
            note("Port security", section, ln, "")
            continue
        if text.lower().startswith("hostname ") and not section:
            ln, what = f"hostname {form['hostname']}", "Name"
        elif re.match(r"(?i)^snmp-server location\b", ln):
            if not form["location"]:
                note("Location", section, ln, "")
                continue
            ln, what = f"snmp-server location {form['location']}", "Location"
        elif _DEFAULT_ROUTE.match(ln):
            ln, what = _DEFAULT_ROUTE.sub(lambda g: g.group(1) + form["gateway"] + g.group(3), ln), "Gateway"
        elif section.lower() == "interface " + here["where"].lower() and text == f"ip address {here['ip']} {here['mask']}":
            ln, what = f" ip address {form['ip']} {form['mask']}", "IP address"
        elif re.match(r"(?i)^vlan\s+\d+$", section) and re.match(r"(?i)^name\s", text):
            vid = int(section.split()[1])
            vid = number.get(vid, vid)
            if vid in names:
                ln, what = f" name {names[vid]}", "VLAN name"
        elif not _TEXT.match(ln):
            ln, what = _svi(_renumber(ln, number), svis), "VLAN number"
        note(what, section, text, ln)
        out.append(ln)
        single = re.match(r"(?i)^vlan\s+(\d+)$", ln)
        if single:
            named.add(int(single.group(1)))
            vid = int(single.group(1))
            old_has_name = any(t.lower().startswith("name ") for t in _inside(lines, head))
            if vid in names and not old_has_name:
                out.append(f" name {names[vid]}")
                note("VLAN name", head, "", out[-1])
    extra = []
    for v in form["vlans"]:                                  # added VLANs, and names for the ones in a list ("vlan 10,20")
        if v["new"] not in named and (not v["old"] or v["name"]):
            extra += [f"vlan {v['new']}"] + ([f" name {v['name']}"] if v["name"] else []) + ["!"]
            if not v["old"]:
                note("New VLAN", "", "", f"vlan {v['new']}")
            if v["name"]:
                note("VLAN name", f"vlan {v['new']}", "", f"name {v['name']}")
    at = next(i for i, ln in enumerate(out) if ln.lower().startswith("interface "))
    out[at:at] = extra
    end = out.index("end") if "end" in out else len(out) - 1
    tail = []
    if form["location"] and not any(re.match(r"(?i)^snmp-server location\b", ln) for ln in out):
        tail.append(f"snmp-server location {form['location']}")
        note("Location", "", "", tail[-1])
    if not any(_DEFAULT_ROUTE.match(ln) for ln in out):
        tail.append(("ip route 0.0.0.0 0.0.0.0 " if "ip routing" in [ln.strip() for ln in out] else "ip default-gateway ") + form["gateway"])
        note("Gateway", "", "", tail[-1])
    out[end:end] = tail
    return out, changes


def vlan_ids(lines):
    """The VLANs the config makes."""
    ids = {1}
    for ln, section, banner in sections(lines):
        m = re.match(rf"(?i)^vlan\s+({_LIST})$", ln)
        if m and not banner and not section:
            ids.update(_numbers(m.group(1)))
    return ids


def _carries(conf, vlan):
    """'' when this port, set up like conf, carries the VLAN, else what's wrong."""
    low = [c.lower() for c in conf]
    if "shutdown" in low:
        return "is shut down"
    if "no switchport" in low:
        return "is a routed port"
    if "switchport mode trunk" not in low:
        access = next((int(c.split()[-1]) for c in low if re.match(r"switchport access vlan \d+$", c)), 1)
        if "switchport mode access" in low:
            return "" if access == vlan else f"is in VLAN {access}, not the management VLAN {vlan}"
        return "isn't set to be a trunk or an access port, so what it becomes depends on the other end"
    lists = [c for c in low if c.startswith("switchport trunk allowed vlan ")]
    if not lists:
        return ""
    allowed = set()
    for c in lists:
        rest = c[len("switchport trunk allowed vlan "):].replace("add ", "")
        if rest == "all":
            return ""
        if rest.startswith("except "):
            allowed |= set(range(1, 4095)) - set(_numbers(rest[7:]))
        elif rest != "none":
            allowed |= set(_numbers(rest))
    return "" if vlan in allowed else f"is a trunk that doesn't allow the management VLAN {vlan}"


def _names_old_vlan(line, old):
    """Does a description, a name or a remark still say an old VLAN's number? Those are words, so they aren't changed."""
    if re.match(r"(?i)^\s*(?:hostname|snmp-server\s+location)\b", line):
        return False                                         # typed on the page
    if _TEXT.match(line):
        return any(re.search(rf"(?i)vlan[\s_-]*0*{n}(?!\d)", line) for n in old)
    return any(re.search(rf"(?i)vlan(?:[_-]0*{n}(?!\d)|0+{n}(?!\d)|{n}_)", line) for n in old)


def blockers(facts, lines):
    """Why this switch can't start with these lines as its startup config."""
    stops = []
    if facts["vtp"]["mode"] != "transparent" or not facts["vtp"]["in_config"]:
        mode = facts["vtp"]["mode"] or "unknown"
        stops.append(f"Its VTP mode is {mode}. It has to be transparent, or it ignores the new VLANs, and in server mode it could overwrite the "
                     "VLANs of other switches. On Config change, send \"vtp mode transparent\" to it, then read it again. If other switches "
                     "get their VLANs from this one, they keep the ones they have but stop getting new ones.")
    if not facts["tcl"]:
        stops.append("Its software has no tclsh, which is how the app writes the file on the switch.")
    if facts["register"] and int(facts["register"], 16) & 0x40:
        stops.append(f"Its configuration register is {facts['register']}, which makes it skip the startup config when it starts.")
    size = sum(len(ln) + 1 for ln in lines)
    if facts["free"] is not None and facts["free"] < 2 * size + 100_000:
        stops.append(f"There isn't enough room on its flash ({facts['free']:,} bytes free).")
    odd = next((ln for ln in lines if re.search(r"[^\x20-\x7e\t]", ln)), None)
    if odd:
        stops.append(f"This line has a character that can't be copied safely: {mask_secrets(odd)[:80]}")
    return stops


def build(facts, form, example=None):
    """"manual" is what the copy can't do, for the report: [{"what", "lines", "todo", "text" (its warning, if any)}].
    {"stops", "warnings", "lines" (with passwords: memory only), "removed", "added", "changes"}. form is clean_form()'s."""
    stops, warn = [], []
    name = facts["hostname"] or facts["address"]
    if not facts["management"]:
        return {"stops": ["The app couldn't tell which address is this switch's own: " + (
            "it has none typed in (DHCP?)." if not facts["addresses"] else
            f"none of its addresses ({', '.join(a['ip'] for a in facts['addresses'])}) is the one on your switch list.")],
            "warnings": [], "lines": [], "removed": [], "added": [], "changes": [], "manual": []}
    here = facts["management"]
    lines, changes = new_lines(facts, form)
    stops += blockers(facts, lines)
    if len(facts["gateways"]) > 1:
        stops.append(f"It has more than one default gateway ({', '.join(facts['gateways'])}). The app can't tell which one to change.")
    secs = [(ln.strip(), section) for ln, section, banner in sections(lines) if not banner]
    manual = []

    def by_hand(what, found, todo, text=""):
        """found: [(line, section)]."""
        manual.append({"what": what, "lines": [{"section": mask_secrets(s), "line": mask_secrets(ln)} for ln, s in found], "todo": todo, "text": text})
        if text:
            warn.append(text)

    was = {v["id"] for v in facts["vlans"]} | vlan_ids(config_lines(facts["_text"]))
    moved = {v["old"] for v in form["vlans"] if v["old"]}
    for v in form["vlans"]:
        if v["old"] and v["old"] not in was:
            stops.append(f"VLAN {v['old']} isn't on this switch.")
        if v["new"] in was - moved and v["new"] != v["old"]:
            stops.append(f"VLAN {v['new']} is already on this switch for something else. Match that one to a new number too.")
    made = vlan_ids(lines)
    vlan = form["management_vlan"]
    on_vlan = re.match(r"(?i)^vlan\s*\d+$", here["where"])
    if on_vlan:
        if vlan not in made:
            stops.append(f"The management VLAN {vlan} won't be on the switch. Add it to the VLAN list.")
        heads = [ln.strip().lower() for ln in lines if ln.lower().startswith("interface vlan")]
        if len(heads) != len(set(heads)):
            stops.append(f"The switch already has another interface Vlan{vlan}.")
        up = next((u for u in facts["uplinks"] if u["port"] == form["uplink"]), None)
        if not up or not up["header"]:
            stops.append("Pick the port that will be its uplink in the new building.")
        else:
            conf = _inside(lines, up["header"])
            why = _carries(conf, vlan)
            if why:
                (warn if "depends" in why else stops).append(f"The uplink {up['port']} {why}.")
            group = next((re.match(r"(?i)^channel-group (\d+)", c) for c in conf if c.lower().startswith("channel-group ")), None)
            if group:
                warn.append(f"The uplink is in a port-channel (Po{group.group(1)}). The switch it plugs into has to be set up for that too.")
                why = _carries(_inside(lines, f"interface Port-channel{group.group(1)}"), vlan)
                if why and "depends" not in why:
                    stops.append(f"Port-channel{group.group(1)} {why}.")
            if any(re.match(r"(?i)^ip dhcp snooping$", ln) for ln in lines) and "ip dhcp snooping trust" not in [c.lower() for c in conf]:
                warn.append(f"DHCP snooping is on, and the uplink {up['port']} isn't trusted, so devices may not get addresses.")
            native = [c.split()[-1] for c in conf if c.lower().startswith("switchport trunk native vlan ")]
            warn.append(f"The other end of the uplink has to allow VLAN {vlan} too, with native VLAN {native[0] if native else 1}. "
                        "Check that port in the new building.")
    else:
        warn.append(f"Its address is on {here['where']}, not on a VLAN, so the app can't check the uplink for it.")

    low = [ln.strip().lower() for ln in lines]
    if any(ln.startswith(("tacacs", "radius", "aaa authentication login")) for ln in low):
        local = any(ln.startswith("username ") for ln in low)
        warn.append("It checks logins with a TACACS or RADIUS server, which has to know the new IP address. " +
                    ("It has a local user too: make sure you know that password." if local else "It has NO local user, so if that server "
                     "doesn't answer, nobody can log in. Add one first."))
    if any(ln.startswith("aaa accounting commands") for ln in low):
        warn.append("It reports every typed command to a server. The config is typed in line by line, so that server's log will have it, "
                    "scrambled passwords included.")
    if any(re.match(r"snmp-server group \S+ v3\b", ln) for ln in low):
        by_hand("SNMPv3 users", [s for s in secs if re.match(r"(?i)snmp-server group \S+ v3\b", s[0])],
                "They're never shown in a config, so they aren't in the copy. If SNMP doesn't answer after the move, type each one again: "
                "snmp-server user NAME GROUP v3 auth sha PASSWORD priv aes 128 PASSWORD",
                "It uses SNMPv3. A switch doesn't show its SNMPv3 users in the config, so check after the move that SNMP still works.")
    if facts["protocol"] == "ssh" or any(re.match(r"transport input (?:.*\bssh\b|all)", ln) for ln in low):
        by_hand("SSH keys", [], "They're never shown in a config, so they aren't in the copy. They should still be on the switch. If SSH doesn't "
                "connect after the move, type this on the console: crypto key generate rsa modulus 2048")
    if form["hostname"] != facts["hostname"]:
        if facts["protocol"] == "ssh":
            warn.append("On some versions, SSH stops working after the switch's name changes, until its keys are made again on the console. "
                        "To be safe, keep the old name now and change it after the move.")
    if form["drop_sticky"] and facts["sticky"]:
        by_hand("Port security addresses, left out", [(c["before"], c["section"]) for c in changes if c["what"] == "Port security"],
                "The switch learns the new building's devices itself. One that was typed in by hand (without the word sticky) has to be typed "
                "again for the new device.",
                f"Port security's learned MAC addresses ({facts['sticky']}) are left out, so the devices in the new building aren't blocked.")
    elif facts["sticky"]:
        warn.append(f"It keeps port security's learned MAC addresses ({facts['sticky']}). Other devices on those ports get blocked.")
    if any(re.match(r"spanning-tree vlan \S+ (?:priority (?:\d|[12]\d|\d)\d{0,3}$|root)", ln) and not ln.endswith(" 32768") for ln in low):
        warn.append("It has a low spanning-tree priority, so it could become the root in the new building.")
    if any(ln == "ip routing" for ln in low) or len(facts["addresses"]) > 1:
        others = [f"{a['where']} {a['ip']}" for a in facts["addresses"] if a is not here]
        if others:
            by_hand("Its other addresses, not changed", [(f"ip address {a['ip']} {a['mask']}", f"interface {a['where']}") for a in facts["addresses"] if a is not here],
                    "Change or remove the ones that don't belong in the new building.",
                    "It has other addresses, which stay as they are: " + ", ".join(others[:6]) + ".")
    in_one = [h for h in portcopy.headers(cc.entries("\n".join(lines))) if _default_vlan(_inside(lines, h))]
    loose = len(in_one)
    if loose and moved:
        by_hand("Ports in VLAN 1, not changed", [(h, "") for h in in_one], "Give each one a VLAN if VLAN 1 isn't used in the new building.",
                f"{loose} port{' is' if loose == 1 else 's are'} in VLAN 1 and stay{'s' if loose == 1 else ''} there.")
    if not facts["saved"]:
        warn.append("Its running config has changes that were never saved. They're part of the new config, and undoing keeps them too.")
    if example:
        theirs = {v["id"] for v in example["vlans"]}
        missing = sorted((made - {1}) - theirs)
        if missing:
            warn.append(f"{example['hostname'] or example['address']} doesn't have VLAN {_ranges(missing)}. Check that the new building has "
                        f"{'it' if len(missing) == 1 else 'them'}.")
        if example["management"] and example["management"]["mask"] != form["mask"]:
            warn.append(f"{example['hostname'] or example['address']} uses the mask {example['management']['mask']}, not {form['mask']}.")
        if example["gateways"] and form["gateway"] not in example["gateways"]:
            warn.append(f"{example['hostname'] or example['address']} uses the gateway {example['gateways'][0]}, not {form['gateway']}.")
    old_net = ipaddress.IPv4Interface(f"{here['ip']}/{here['mask']}").network
    if ipaddress.IPv4Address(form["ip"]) not in old_net:
        still = []
        for ln, section in secs:
            for found in _IP.findall(ln):
                try:
                    if ipaddress.IPv4Address(found) in old_net:
                        still.append((ln, section))
                        break
                except ValueError:
                    pass
        if still:
            by_hand("Addresses from the old building, not changed", still, "Change the ones that should be the new building's addresses.",
                    "These lines still have an address from the old building: " + "; ".join(mask_secrets(ln) for ln, _s in still[:8]) + (f"; and {len(still) - 8} more" if len(still) > 8 else "") + ".")
    words = [s for s in secs if _names_old_vlan(s[0], [v["old"] for v in form["vlans"] if v["old"] and v["old"] != v["new"]])]
    if words:
        by_hand("Names and descriptions with an old VLAN number, not changed", words, "They're only words, so nothing breaks. Fix the ones that are wrong now.")
    gone, new = cc.compare(cc.entries(facts["_text"]), cc.entries("\n".join(lines)))
    if not gone and not new:
        stops.append(f"Nothing would change on {name}.")
    return {"stops": stops, "warnings": warn, "lines": lines, "removed": cc._shown(gone), "added": cc._shown(new),
            "changes": changes, "manual": manual}


def _default_vlan(conf):
    low = [c.lower() for c in conf]
    return not any(c.startswith(("switchport access vlan", "switchport mode trunk", "no switchport", "channel-group", "ip address", "shutdown", "no ip address"))
                   for c in low)


def answers(ip):
    """Does something answer a ping at this address, from this PC?"""
    windows = sys.platform == "win32"
    try:
        r = subprocess.run(["ping", "-n" if windows else "-c", "2", "-w" if windows else "-W", "1000" if windows else "1", ip],
                           capture_output=True, text=True, timeout=10, **({"creationflags": 0x08000000} if windows else {}))
    except (OSError, subprocess.SubprocessError):
        return False
    return "ttl=" in r.stdout.lower()                         # Windows exits 0 for "host unreachable" too


# ---------------------------------------------------------------------------
# After the move
# ---------------------------------------------------------------------------
def _kept(lines):
    """A config's lines to keep on the PC and compare after the move: [[section, line]], secrets masked. Without a
    certificate's text (the switch makes its own again) and a banner's."""
    return [[mask_secrets(" > ".join(p)), mask_secrets(" ".join(t.split()))] for p, t in cc.entries("\n".join(lines))
            if not (p and p[0].lower().startswith("crypto pki certificate chain"))]


def not_taken(move, lines):
    """What the switch did with the new config when it started: {"when", "missing", "extra"}, or None for a move that
    was saved without its lines."""
    if "lines" not in move:
        return None

    def same(ents):                                          # one setting, two spellings
        return [(s, re.sub(r"(?i)^(spanning-tree portfast) edge\b", r"\1", ln)) for s, ln in ents if ln != "no shutdown"]
    gone, new = cc.compare(same(move["lines"]), same(_kept(lines)))
    if move.get("text"):                                     # only what was in the text file is known, not the whole config
        new = []
    return dict({"when": datetime.now().strftime("%Y-%m-%d %H:%M")},
                **{k: [{"section": s, "line": ln} for s, ln in side] for k, side in (("missing", gone), ("extra", new))})


def check_one(switch, login, timeout, move):
    """Log in at the new address and look. Never raises, never changes anything."""
    try:
        conn = cc._connect(switch, login, timeout)
    except Exception as exc:                                   # noqa: BLE001
        return cc._result(switch, "unreachable", sw.friendly_error(exc))
    try:
        text, _ents = cc.read_config(conn, "cisco_ios")
        out = {k: conn.send_command(COMMANDS[k], read_timeout=cc.CONFIG_TIMEOUT) for k in ("vlans", "status", "descriptions", "cdp", "lldp")}
        ping = conn.send_command(f"ping {move['gateway']}", read_timeout=60)
    except Exception as exc:                                   # noqa: BLE001
        return cc._result(switch, "problem", str(exc) if isinstance(exc, ValueError) else sw.friendly_error(exc))
    finally:
        cc._close(conn)
    lines = config_lines(text)
    there = {int(i) for i in re.findall(r"(?m)^(\d{1,4})\s+\S", out["vlans"])}
    missing = sorted(set(move["vlan_ids"]) - there)
    ports = {portcopy.port_id(p["port"]): p for p in lldp.document(switch, out)["ports"]}
    uplink = ports.get(portcopy.port_id(move["uplink"]), {})
    heard = [n["name"] for n in uplink.get("neighbors", []) if n["kind"] == "network"]
    name = next((ln.split(None, 1)[1] for ln in lines if ln.lower().startswith("hostname ")), "")
    checks = [
        {"ok": name == move["hostname"], "text": f"Its name is {name}" + ("" if name == move["hostname"] else f", not {move['hostname']}")},
        {"ok": f" ip address {move['ip']} {move['mask']}" in lines, "text": f"It has the address {move['ip']} {move['mask']}"},
        {"ok": bool(re.search(r"(?i)success rate is [1-9]", ping)), "text": f"It reaches its gateway {move['gateway']}"},
        {"ok": not missing, "text": "It has every VLAN" if not missing else f"VLAN {_ranges(missing)} isn't on it"},
        {"ok": uplink.get("status") == "connected", "text": f"The uplink {move['uplink']} is {uplink.get('status') or 'not found'}"
                                                            + (f", to {', '.join(heard)}" if heard else "")}]
    down = [c for c in checks if not c["ok"]]
    same = fingerprint(lines) == move["prepared"]
    after = not_taken(move, lines) if checks[1]["ok"] else None
    notes = []
    dark = [f"{p['new']} (was {p['old']}{', ' + p['description'] if p['description'] else ''})" for p in move.get("ports", [])
            if p["status"] == "connected" and ports.get(portcopy.port_id(p["new"]), {}).get("status") != "connected"]
    if dark:                                                 # a replacement: a cable in the wrong port, or a computer that's off
        notes.append(f"{len(dark)} port{' was' if len(dark) == 1 else 's were'} in use on the old switch and {'is' if len(dark) == 1 else 'are'}n't now. Check the "
                     f"cable{'' if len(dark) == 1 else 's'}: " + ", ".join(dark[:30]) + (f", and {len(dark) - 30} more" if len(dark) > 30 else "") + ".")
    if after and after["missing"]:
        n = len(after["missing"])
        notes.append(f"{n} line{'' if n == 1 else 's'} of the new config {'isn' if n == 1 else 'aren'}'t on the switch. The report lists "
                     f"{'it' if n == 1 else 'them'}, to type by hand.")
    elif not same and not down and not move.get("text"):
        notes.append("Its config isn't exactly the prepared one, but no line is missing. " if after else
                     "Its config isn't exactly the prepared one. ")
        notes[0] += "Some versions write a few lines their own way. Compare it if something acts up."
    return cc._result(switch, "problem" if down else "ran", f"{len(down)} of {len(checks)} checks failed." if down else "It came up as planned.",
                      checks=checks, notes=notes, _after=after)


# ---------------------------------------------------------------------------
# Saved moves
# ---------------------------------------------------------------------------
# status: "prepared", "unsure" (the switch was lost while its startup config was being copied), "undone" or "moved"
WAITING = ("prepared", "unsure")


def new_address(move):
    """Where the switch answers after the move: the new address, on the same port when the switch list has one."""
    _host, colon, port = move["old_address"].partition(":")
    return move["ip"] + colon + port


def save_move(out_dir, switch, facts, form, plan, who, sure=True, more=None):
    """more: what Replace a switch adds."""
    folder = Path(out_dir) / datetime.now().strftime("%Y%m%d-%H%M%S")
    folder.mkdir(parents=True, exist_ok=True)
    move = {"created": datetime.now().strftime("%Y-%m-%d %H:%M"), "status": "prepared" if sure else "unsure", "who": who,
            "old_address": switch["address"],
            "old_ip": facts["management"]["ip"], "old_name": facts["hostname"], "type": switch["type"], "protocol": switch["protocol"],
            "vlan_ids": sorted(vlan_ids(plan["lines"])), "prepared": fingerprint(plan["lines"]),
            "running": fingerprint(config_lines(facts["_text"])), "warnings": plan["warnings"], "removed": plan["removed"], "added": plan["added"],
            "changes": plan["changes"], "manual": plan["manual"], "lines": _kept(plan["lines"]),
            **{k: form[k] for k in ("ip", "mask", "gateway", "hostname", "location", "building", "uplink", "vlans", "management_vlan")}}
    move.update(more or {})
    write_move(folder, move)
    return folder


def write_move(folder, move):
    (folder / "move.json").write_text(json.dumps(move, indent=1), encoding="utf-8")
    run = {k: move[k] for k in ("created", "status", "who", "old_address", "old_name", "hostname", "ip")}
    run.update({k: move[k] for k in ("kind", "replaces", "text") if k in move})
    (folder / "run.json").write_text(json.dumps(run, indent=2), encoding="utf-8")


def list_runs(out_dir, limit=20):
    return portdocs.list_runs(out_dir, limit)


def waiting(out_dir):
    """The switches with a prepared startup config: saving the config on one erases it. Every page that can save warns."""
    return [dict({k: r[k] for k in ("run", "old_name", "old_address")}, kind=r.get("kind", "move")) for r in list_runs(out_dir, limit=10000) if r["status"] in WAITING]


def changes_of(move):
    """What the report shows. A move saved before the report was added only has the lines that went and came."""
    if "changes" in move:
        return move["changes"]
    return ([{"what": "Left out", "section": e["section"], "before": e["line"], "after": ""} for e in move["removed"]] +
            [{"what": "Added", "section": e["section"], "before": "", "after": e["line"]} for e in move["added"]])


def load_move(out_dir, run):
    folder = portdocs.run_folder(out_dir, run) if isinstance(run, str) else None
    return (folder, json.loads((folder / "move.json").read_text(encoding="utf-8"))) if folder else (None, None)
