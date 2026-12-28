"""
Port descriptions: what each port's description says, what's really on the port, and what the description should say.

Two checks, both look only:

  * "trunks": every trunk port (and every port with another switch on it) on the chosen switches. It should name the
    switch on the other end and the port it's plugged into there: "C4-DIST-1 Te1/1/4".
  * "ports": every port of one switch. It should name every device on the port, computers first and phones last:
    "LIB-PC-014, SEP0011AABBCCDD".

A device's name comes from itself (CDP or LLDP), else from Windows DHCP, else from the Device tracker's last scans. A
device with no name anywhere is written as its MAC address. Switches are read the way Access points reads them
(aps.read_all): over SNMP, and by logging in only where SNMP can't and only when asked.

Updating the ticked ports goes through configchange.change_one with plan_update: nothing is sent to a switch where a
description isn't what the report showed.

A check is saved in data/descriptions/<date-time>/: data.json (the page), port-descriptions.csv, run.json (a summary).
"""

import csv
import io
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import analyzer
import aps
import lldp
import network
import portcopy
import portdocs
import switches as sw

KINDS = ("trunks", "ports")
OK, CLOSE, WRONG, EMPTY, UNKNOWN = "ok", "close", "wrong", "empty", "unknown"
STATES = {OK: "Right", CLOSE: "Close", WRONG: "Doesn't match", EMPTY: "No description", UNKNOWN: "Can't tell"}
LIMITS = {"dell_powerconnect": 64}               # the longest description each type takes
LIMIT = 200
QUOTED = ("dell_powerconnect", "aruba_mas")      # these want "quotes" around a description with spaces
_ORDER = {"pc": 0, "other": 1, "ap": 2, "network": 3, "phone": 9}      # computers first, phones last
_BAD = re.compile(r'[^\x20-\x7e]|[?"\\^]')      # ? asks the switch for help; quotes and ^ end or start something

COLUMNS = [("Building", "building"), ("Switch", "switch"), ("Switch address", "address"), ("Port", "port"), ("Status", "status"),
           ("VLAN", "vlan"), ("Description now", "current"), ("Description should be", "suggested"), ("Result", "result"),
           ("Why", "why"), ("What's on the port", "on_port"), ("Read by", "read_by")]


# ---------------------------------------------------------------------------
# What the description should say
# ---------------------------------------------------------------------------
def tidy(text):
    """A name as it can go in a description."""
    return " ".join(_BAD.sub("", str(text or "")).split())


def _plain_name(name):
    """'lib-pc-014.example.edu' -> 'lib-pc-014'. Anything that isn't a full DNS name stays."""
    return name.split(".")[0] if re.fullmatch(r"[A-Za-z0-9-]*[A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+){2,}", name) else name


def their_port(text):
    """The other switch's port, short. '' for an id that means nothing to a person (a MAC address, a long number)."""
    port = tidy(analyzer.short_port(str(text or "").strip()))
    return "" if lldp._mac(port) or re.fullmatch(r"\d{4,}", port) or len(port) > 24 else port


def join(names, vendor=""):
    """The names with commas, cut to what the switch takes: 'A, B +2 more'."""
    limit = LIMITS.get(vendor, LIMIT)
    whole = ", ".join(names)
    if len(whole) <= limit:
        return whole
    for n in range(len(names) - 1, 0, -1):
        text = f"{', '.join(names[:n])} +{len(names) - n} more"
        if len(text) <= limit:
            return text
    return whole[:limit].strip()


def _says(text, name):
    """Is this name in the text as a whole? C4-DIST-1 isn't in 'C4-DIST-10'."""
    return bool(re.search(rf"(?i)(?<![A-Za-z0-9-]){re.escape(name)}(?![A-Za-z0-9-])", text))


def judge(current, suggested, names, port=""):
    """(state, why). names: what the description has to mention; port: the other switch's port."""
    now = " ".join(current.split())
    if not suggested:
        return UNKNOWN, ""
    if not now:
        return EMPTY, ""
    if now.lower() == suggested.lower():
        return OK, ""
    missing = [n for n in names if not _says(now, n)]
    if missing:
        return WRONG, "It doesn't say " + ", ".join(missing[:4]) + (f" and {len(missing) - 4} more" if len(missing) > 4 else "") + "."
    if port and not _says(now, port):
        return CLOSE, f"It names the switch, but not its port ({port})."
    return CLOSE, "It names everything on the port, written another way."


def _is_trunk(info, heard):
    """A port between switches, as far as its VLANs say. A phone's port with a tagged voice VLAN isn't one."""
    return info.get("vlan") == "trunk" and len(info.get("tagged") or []) != 1 and not any(d["kind"] == "phone" for d in heard)


def _switch_name(nb, dev, by_ip):
    return (tidy(network.short_name(lldp._blank(nb.get("name")))) or tidy(by_ip.get(dev["ip"], "")) or tidy(dev["name"]))


def _heard(read, by_ip, listed_names):
    """{port key: [device]}: what announced itself on each port."""
    by_port = defaultdict(list)
    for nb in read["neighbors"]:
        by_port[analyzer.match_key(nb["local"])].append(nb)
    out = {}
    for key, found in by_port.items():
        out[key] = []
        for nb in lldp.merge(found):
            dev = lldp._device(nb)
            name = network.short_name(lldp._blank(nb.get("name")))
            kind = "network" if nb["kind"] == "network" or dev["ip"] in by_ip or name.lower() in listed_names else nb["kind"]
            nameless = dev["name"] in (dev["mac"], dev["ip"], dev["model"], "(no name)")
            d = {"kind": kind, "mac": dev["mac"], "ip": dev["ip"], "model": dev["model"], "their_port": "",
                 "name": "" if nameless else tidy(_plain_name(dev["name"])), "named_by": "" if nameless else dev["found_by"]}
            if kind == "network":
                d["name"], d["their_port"] = _switch_name(nb, dev, by_ip), their_port(dev["their_port"])
                d["named_by"] = dev["found_by"]
            out[key].append(d)
    return out


def _with_macs(devices, macs, info, arp):
    """Add the devices only the MAC table knows. macs: [{"mac", "vlan"}] on this port."""
    voice = str(info.get("voice_vlan") or "")
    vlans = defaultdict(set)
    for m in macs:
        if m.get("mac"):
            vlans[m["mac"]].add(str(m.get("vlan") or ""))
    left = {m: v for m, v in vlans.items() if m not in {d["mac"] for d in devices}}
    for d in devices:                                     # something that announced itself without its MAC address
        if d["mac"]:
            continue
        same = [m for m in left if d["ip"] and arp.get(m) == d["ip"]]
        if not same and d["kind"] == "phone" and voice:
            same = [m for m in left if voice in left[m]]
        if len(same) == 1:
            d["mac"] = same[0]
            left.pop(same[0])
    for mac in sorted(left):
        devices.append({"kind": "phone" if voice and left[mac] == {voice} else "other", "mac": mac, "ip": arp.get(mac, ""), "model": "",
                        "their_port": "", "name": "", "named_by": ""})
    return devices


def _give_names(devices, leases, known):
    """leases: tracker.read_dhcp's {mac: {"name", "ip"}}. known: {mac: {"name", "kind"}} from the Device tracker."""
    for d in devices:
        for source, found in (("DHCP", leases.get(d["mac"])), ("Device tracker", known.get(d["mac"]))):
            if not d["mac"] or not found:
                continue
            if d["kind"] == "other" and found.get("kind") in ("phone", "pc", "ap"):
                d["kind"] = found["kind"]
            d["ip"] = d["ip"] or found.get("ip", "")
            if not d["name"] and tidy(found.get("name")):
                d["name"], d["named_by"] = tidy(_plain_name(found["name"])), source


def _shown(d):
    """What goes in the description for one device."""
    return d["name"] or d["mac"] or d["ip"] or "unknown device"


def rows_for(read, kind, listed, busy=40, leases=None, known=None):
    """(one row per port to look at, notes) for one switch. `read` is aps.switch_read()'s shape."""
    by_ip = {s["address"]: s.get("name") or s["address"] for s in listed}
    listed_names = {(s.get("name") or "").lower() for s in listed} - {""}
    heard = _heard(read, by_ip, listed_names)
    macs = defaultdict(list)
    for m in read["macs"]:
        macs[analyzer.match_key(m["port"])].append(m)
    rows, phone_ports = [], 0
    for name, info in read["ports"].items():
        key = analyzer.match_key(name)
        devices, here = heard.get(key, []), macs.get(key, [])
        links = [d for d in devices if d["kind"] == "network"]
        trunk = _is_trunk(info, devices)
        if kind == "trunks" and not links and not trunk:
            phone_ports += info.get("vlan") == "trunk"
            continue
        count = len({m["mac"] for m in here})
        notes, port = [], ""
        if links:                                         # a switch: what's behind it is only passing through
            devices, names = links, []
            for d in links:
                names.append(f"{_shown(d)} {d['their_port']}".strip())
            port = links[0]["their_port"] if len(links) == 1 else ""
            must = [_shown(d) for d in links]
        else:
            if not trunk and not any(d["kind"] == "ap" for d in devices):
                if count > busy:
                    notes.append(f"{count} MAC addresses are on it, so it may go to another switch that didn't say who it is.")
                else:
                    devices = _with_macs(devices, here, info, read["arp"])
            elif trunk and not devices:
                notes.append("A trunk, but nothing on the other end said who it is" + (f" ({count} MAC addresses are on it)" if count else "") +
                             ". Is CDP or LLDP on at both ends?")
            _give_names(devices, leases or {}, known or {})
            devices.sort(key=lambda d: (_ORDER.get(d["kind"], 1), not d["name"], _shown(d).lower()))
            names = must = [_shown(d) for d in devices]
            if any(not d["name"] for d in devices):
                notes.append("No name was found for " + ", ".join(_shown(d) for d in devices if not d["name"]) + ".")
        current = " ".join(str(info.get("description") or "").split())
        suggested = join(names, read["type"])
        if suggested != ", ".join(names):
            notes.append("Not everything fits in one description on this switch.")
        state, why = judge(current, suggested, must, port)
        if state == WRONG and suggested != ", ".join(names) and current.lower() == suggested.lower():
            state, why = OK, ""
        if state == UNKNOWN and not notes:
            notes.append("Nothing was seen on this port.")
        up = info["status"] if "status" in info else lldp.status_word(
            "up" if info.get("oper") == "up" else "disabled" if info.get("admin") == "down" else "down" if info.get("oper") else "")
        rows.append({"address": read["address"], "switch": read["name"], "type": read["type"], "building": read["building"],
                     "port": name, "vlan": info.get("vlan", ""), "status": up, "current": current, "suggested": suggested,
                     "state": state, "result": STATES[state], "why": " ".join([why] * bool(why) + notes), "devices": devices,
                     "on_port": "; ".join(_about(d) for d in devices), "read_by": read.get("read_by", "SNMP")})
    rows.sort(key=lambda r: analyzer.port_key(r["port"]))
    left = [f"{read['name']} ({read['address']}): {phone_ports} port{'' if phone_ports == 1 else 's'} with a tagged phone VLAN "
            "left out, since they aren't trunks between switches."] if phone_ports else []
    return rows, left


def _about(d):
    parts = [lldp.KINDS[d["kind"]] if d["kind"] != "other" else "Device", _shown(d)]
    more = [x for x in (f"port {d['their_port']}" if d["their_port"] else "", d["mac"] if d["mac"] != parts[1] else "",
                        d["ip"] if d["ip"] != parts[1] else "", f"named by {d['named_by']}" if d["named_by"] else "") if x]
    return f"{parts[0]} {parts[1]}" + (f" ({', '.join(more)})" if more else "")


# ---------------------------------------------------------------------------
# Changing them
# ---------------------------------------------------------------------------
def clean(text, vendor):
    """(the description as it will be sent, problem)."""
    text = str(text or "")
    if any(ord(c) < 32 and c not in "\t" for c in text):
        return "", "has a line break or another character that can't be sent"
    text = " ".join(text.split())
    limit = LIMITS.get(vendor, LIMIT)
    if not text:
        return "", "is empty"
    bad = _BAD.search(text)
    if bad:
        return "", f"has {bad.group(0)} in it, which a switch can't take in a description"
    if len(text) > limit:
        return "", f"is {len(text)} characters long. This switch takes {limit}"
    return text, ""


def line_for(text, vendor):
    return f'description "{text}"' if vendor in QUOTED and " " in text else f"description {text}"


def _description(ents, header):
    for line in portcopy.lines_of(ents, header):
        m = re.match(r"(?i)^description\s+(.*)$", line)
        if m:
            return " ".join(m.group(1).strip().strip("\"'").split())
    return ""


def _same_as_seen(now, seen):
    """SNMP can stop at 64 characters, so a longer one that starts the same is the same."""
    return now == seen or (len(seen) >= 60 and now.startswith(seen))


def _header(heads, port):
    """The port's 'interface ...' line. Some switches leave a port with no settings out of the config: then it's named
    the way its neighbors are."""
    hits = portcopy.find_port(heads, port)
    if hits:
        return hits[0] if len(hits) == 1 else ""
    letters, number = portcopy.port_id(port)
    for h in heads:
        theirs, n = portcopy.port_id(h[len("interface "):])
        if theirs == letters and number and n and h.count(n) == 1 and n.count("/") == number.count("/"):
            return h.replace(n, number)
        if not number and not n and letters != theirs and re.sub(r"\d+$", "", letters) == re.sub(r"\d+$", "", theirs):    # 1/g5, 1/g6
            return h[:-len(theirs)] + letters if h.lower().endswith(theirs) else ""
    return ""


def plan_update(picks, vendor):
    """For configchange.change_one. picks: [{"port", "old", "new"}], old as the report showed it."""
    def plan(ents):
        heads, todo, changed, lost = portcopy.headers(ents), [], [], []
        for p in picks:
            header = _header(heads, p["port"])
            now = _description(ents, header) if header else ""
            if not header:
                lost.append(p["port"])
            elif now == p["new"]:
                continue
            elif not _same_as_seen(now, p["old"]):
                changed.append(p["port"])
            else:
                todo.append((header, p["port"], p["new"]))
        if lost:
            return {"state": "problem", "detail": f"{', '.join(lost)} couldn't be found in its config. Nothing was sent."}
        if changed:
            return {"state": "problem", "detail": f"The description of {', '.join(changed)} changed since the check. Check again. "
                                                  "Nothing was sent."}
        if not todo:
            return {"state": "nochange", "detail": "The descriptions are already like that. Nothing was sent."}

        def check(after, gone):
            wrong = [port for header, port, new in todo if _description(after, header) != new]
            if wrong:
                return f"{', '.join(wrong)} didn't get the new description."
            mine = {(header,) for header, _port, _new in todo}
            other = [e for e in gone if e[0] not in mine or not e[1].lower().startswith("description")]
            return f"{len(other)} other line{'' if len(other) == 1 else 's'} went too." if other else ""
        return {"lines": [x for header, _port, new in todo for x in (header, line_for(new, vendor), "exit")], "check": check}
    return plan


# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------
def page_data(reads, kind, listed, scope, busy=40, leases=None, known=None, created=None, notes=()):
    rows, notes = [], list(notes)
    for r in sorted(reads, key=lambda r: (r["building"].lower(), analyzer.port_key(r["name"]))):
        if r.get("notes_login"):
            notes.append(f"{r['name']} ({r['address']}): logging in didn't work either: {r['notes_login']}")
        if r["problem"]:
            continue
        more, left = rows_for(r, kind, listed, busy, leases, known)
        rows += more
        notes += left
        if not r["neighbors"]:
            notes.append(f"{r['name']} ({r['address']}): nothing announced itself (CDP or LLDP)" +
                         (", so its trunks can't be checked." if kind == "trunks" else "."))
        if kind == "ports" and (r["mac_problem"] or not r["macs_ok"]):
            notes.append(f"{r['name']} ({r['address']}): the MAC address table was only partly read, so some devices may be missing. "
                         + r["mac_problem"])
    failed = [{"address": r["address"], "name": r["name"], "problem": r["problem"]} for r in reads if r["problem"]]
    count = Counter(r["state"] for r in rows)
    return {"created": (created or datetime.now()).strftime("%Y-%m-%d %H:%M"), "kind": kind, "scope": scope, "rows": rows,
            "counts": {s: count[s] for s in STATES}, "notes": notes, "failed": failed, "read": len(reads) - len(failed)}


def csv_text(rows):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([c[0] for c in COLUMNS])
    for r in rows:
        writer.writerow([portdocs._cell(r.get(key, "")) for _, key in COLUMNS])
    return buf.getvalue()


def save_run(out_dir, data):
    folder = Path(out_dir) / datetime.now().strftime("%Y%m%d-%H%M%S")
    folder.mkdir(parents=True, exist_ok=True)
    with open(folder / "port-descriptions.csv", "w", encoding="utf-8-sig", newline="") as f:   # BOM: Excel reads UTF-8
        f.write(csv_text(data["rows"]))
    (folder / "data.json").write_text(json.dumps(data), encoding="utf-8")
    run = {k: data[k] for k in ("created", "kind", "scope", "counts", "failed")}
    run.update(switches=data["read"], ports=len(data["rows"]))
    (folder / "run.json").write_text(json.dumps(run, indent=2), encoding="utf-8")
    return folder


def list_runs(out_dir, limit=20):
    return portdocs.list_runs(out_dir, limit)


def run_folder(out_dir, run):
    return portdocs.run_folder(out_dir, run)


def load_data(folder):
    return json.loads((Path(folder) / "data.json").read_text(encoding="utf-8"))


def _read_line(read):
    """What the log says about a switch that was read."""
    n = len(read["neighbors"])
    return f"{len(read['ports'])} ports, {n} announcement{'' if n == 1 else 's'}, {len(read['macs'])} MAC addresses."


def run_job(job, kind, chosen, listed, snmp, settings, out_dir, debug_dir, scope, busy=40, learn=None, logins=None, dhcp=None,
            known=None):
    """dhcp: () -> ({mac: lease}, problem), asked only for "ports", or None when no DHCP server is set up."""
    job.state = "running"
    try:
        title = f"Checking the {'trunk ports' if kind == 'trunks' else 'ports'} on {scope}..."
        needs = (lambda r: bool(r["problem"])) if kind == "trunks" else aps.needs_login
        reads = aps.read_all(job, title, chosen, snmp, settings, debug_dir, logins, needs=needs, about=_read_line)
        leases, notes = {}, []
        if kind == "ports" and dhcp and not job.stop_requested.is_set() and any(not r["problem"] for r in reads):
            job.log("Looking up names in DHCP...")
            leases, problem = dhcp()
            if problem:
                notes.append("DHCP: " + problem)
                job.log("DHCP: " + problem, "warn")
        elif kind == "ports" and not dhcp:
            notes.append("No DHCP server is set up, so a computer that doesn't say its own name is shown by its MAC address. "
                         "Add your DHCP servers on the Device tracker tab.")
        if job.stop_requested.is_set():
            job.state = "stopped"
            job.log("Stopped. Nothing was saved.", "warn")
            return
        data = page_data(reads, kind, listed, scope, busy, leases, known, notes=notes)
        job.report_file = save_run(out_dir, data)
        analyzer.share_learned(job, learn, {r["address"]: {"name": r["hostname"], "location": r["snmp_location"]} for r in reads})
        c = data["counts"]
        job.log(f"Done. {len(data['rows'])} ports: " + ", ".join(f"{STATES[s].lower()}: {c[s]}" for s in STATES if c[s]) + "."
                + (f" {len(data['failed'])} switch(es) couldn't be read." if data["failed"] else ""), "done")
        job.state = "done"
    except Exception as exc:                                   # noqa: BLE001
        job.state = "failed"
        job.log(f"The run stopped with an error: {sw.friendly_error(exc)}", "error")


# ---------------------------------------------------------------------------
# A made-up building (/descriptions/demo), so the page can be seen without reading anything
# ---------------------------------------------------------------------------
def _nb(local, name, port="", kind="network", ip="", source="CDP", mac=""):
    return {"local": local, "source": source, "name": name, "chassis": mac, "port": port, "ip": ip, "caps": "", "platform": "",
            "model": "", "kind": kind}


def _port(description="", vlan="20", voice="120", oper="up"):
    return {"description": description, "vlan": vlan, "voice_vlan": voice, "oper": oper, "admin": "up", "tagged": []}


def _read(address, name, ports, neighbors, macs=(), problem=""):
    return {"address": address, "name": name, "type": "cisco_ios", "building": "M Building", "location": "", "snmp_location": "",
            "hostname": name, "problem": problem, "ports": ports, "neighbors": neighbors, "macs": list(macs), "arp": {},
            "lldp_ok": True, "macs_ok": True, "mac_problem": "", "read_by": "SNMP"}


def demo_reads(kind):
    if kind == "trunks":
        return [
            _read("10.0.40.1", "M-DIST-1", {
                "Te1/0/1": _port("M1-IDF Te1/1/1", "trunk"), "Te1/0/2": _port("M3-IDF uplink", "trunk"),
                "Te1/0/3": _port("to M3-IDF", "trunk"), "Te1/0/4": _port("", "trunk"), "Te1/0/5": _port("spare", "trunk")},
                [_nb("Te1/0/1", "M1-IDF", "TenGigabitEthernet1/1/1"), _nb("Te1/0/2", "M2-IDF", "TenGigabitEthernet1/1/1"),
                 _nb("Te1/0/3", "M3-IDF", "TenGigabitEthernet1/1/1"), _nb("Te1/0/4", "M4-IDF.example.edu", "TenGigabitEthernet2/1/1")]),
            _read("10.0.40.11", "M1-IDF", {"Te1/1/1": _port("UPLINK", "trunk")}, [_nb("Te1/1/1", "M-DIST-1", "TenGigabitEthernet1/0/1")]),
            _read("10.0.40.14", "M4-IDF", {}, [], problem="No answer from 10.0.40.14 over SNMP. Is this PC allowed in its SNMP access list?")]
    m = [{"mac": a, "vlan": v, "port": p} for a, v, p in (
        ("a4bb.6d12.3401", 20, "Gi1/0/1"), ("0011.aabb.cc01", 120, "Gi1/0/1"), ("a4bb.6d12.3402", 20, "Gi1/0/2"),
        ("0011.aabb.cc02", 120, "Gi1/0/2"), ("3c52.82aa.0003", 20, "Gi1/0/3"), ("a4bb.6d12.3404", 20, "Gi1/0/4"),
        ("0011.aabb.cc04", 120, "Gi1/0/4"))]
    return [_read("10.0.40.11", "M1-IDF", {
        "Gi1/0/1": _port("LIB-PC-014, SEP0011AABBCC01"), "Gi1/0/2": _port("LIB-PC-009, SEP0011AABBCC02"), "Gi1/0/3": _port(""),
        "Gi1/0/4": _port("Room M120 front desk"), "Gi1/0/5": _port("Old printer", oper="down"),
        "Gi1/0/6": _port("AP M101", "trunk"), "Te1/1/1": _port("UPLINK", "trunk")},
        [_nb("Gi1/0/1", "SEP0011AABBCC01", "Port 1", "phone"), _nb("Gi1/0/2", "SEP0011AABBCC02", "Port 1", "phone"),
         _nb("Gi1/0/4", "SEP0011AABBCC04", "Port 1", "phone"), _nb("Gi1/0/6", "M101-AP", "bond0", "ap", source="LLDP"),
         _nb("Te1/1/1", "M-DIST-1", "TenGigabitEthernet1/0/1")], m)]


def run_demo(kind):
    leases = {"a4bb.6d12.3401": {"name": "LIB-PC-014", "ip": "10.0.20.14"}, "a4bb.6d12.3402": {"name": "LIB-PC-021", "ip": "10.0.20.21"},
              "3c52.82aa.0003": {"name": "LIB-PRINTER-2", "ip": "10.0.20.80"}}
    data = page_data(demo_reads(kind), kind, [], "a made-up building" if kind == "trunks" else "a made-up switch, M1-IDF",
                     leases=leases, created=datetime(2026, 12, 28, 10, 30))
    data["demo"] = True
    return data
