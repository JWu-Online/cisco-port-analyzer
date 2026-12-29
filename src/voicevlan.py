"""
Voice VLAN check: which ports have an Avaya phone on them, and do those ports have a voice VLAN?

A phone is found two ways: it said so itself (LLDP or CDP), or the port's MAC table has an address that starts with one
of Avaya's prefixes. Ports that lead to another switch are left out, since every phone behind it shows up there too. A
phone that announced itself without saying who made it is kept and marked, so no Avaya phone is dropped quietly.

Switches are read the way Access points reads them (aps.read_all): over SNMP, and by logging in only where SNMP can't and
only when asked. A switch whose voice VLANs couldn't be read gives "Can't tell", never "No voice VLAN".

Adding the voice VLAN to the ticked ports (Cisco Catalyst only) goes through configchange.change_one with plan_add, which
looks at each port's config first and sends nothing to a switch where a port isn't an ordinary desk port.

A check is saved in data/voice/<date-time>/: data.json (the page), phones.csv, run.json (a summary).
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
import configchange
import lldp
import network
import portcopy
import portdesc
import portdocs
import switches as sw
import topology

# Avaya Inc's MAC prefixes in the IEEE registry (checked December 2026, two lookups that agreed). Phones, but also some
# Avaya switches and gateways. The page can change the list.
DEFAULT_PREFIXES = tuple("""
00040d 001b4f 00549f 048a15 10cdae 14612f 24b209 24d921 2cf4c5 3475c7 38bb3c 3c3a73 3cb15b 44322a 506184 50cd22 581626
6049c1 646a52 64a7dd 64c354 6ca849 6cfa58 703018 7038ee 7052c5 707c69 801daa 848371 90fb5b a009ed a01290 a051c6 a4251b
a47886 b0adaa b4475e b4a95a b4b017 bcadab c057bc c4bed4 c81fea c8f406 ccf954 d47856 d4ea0e e45d52 f81547 f873a2 fc8399
fca841""".split())

MISSING, UNUSED, SAME, UNKNOWN, OK = "missing", "unused", "same", "unknown", "ok"
STATES = {MISSING: "No voice VLAN", UNUSED: "Phone isn't using it", SAME: "Port is in the phone VLAN", UNKNOWN: "Can't tell",
          OK: "Has a voice VLAN"}
FIXABLE = ("cisco_ios",)                          # the switches the page can add a voice VLAN (or restart phones) on
BY_HAND = "On this type of switch, set it by hand, or copy a port that works with Config change's Copy ports."
_AVAYA_NAME = re.compile(r"(?i)^AV[A-Z][0-9A-F]{6}$")            # what an Avaya phone calls itself: AVX + half its MAC
_OTHER_MAKER = re.compile(r"(?i)\b(?:cisco|polycom|poly|yealink|mitel|aastra|shoretel|grandstream|snom|panasonic|nec|alcatel|"
                          r"unify|siemens|fanvil|audiocodes|ubiquiti)\b|^SEP[0-9A-F]{12}$|\bCP-\d{4}")
COLUMNS = [("Building", "building"), ("Switch", "switch"), ("Switch address", "address"), ("Location", "location"), ("Port", "port"),
           ("Port description", "description"), ("Status", "status"), ("Result", "result"), ("VLAN", "vlan"), ("Voice VLAN", "voice"),
           ("Suggested voice VLAN", "suggested"), ("Why", "why"), ("Phones", "on_port"), ("Read by", "read_by")]


def prefixes_from(settings):
    """The prefixes to use: the ones saved on the page, else Avaya's."""
    saved = settings.get("phone_prefixes")
    return sorted({aps.prefix_of(p) for p in saved} - {""}) if isinstance(saved, list) else list(DEFAULT_PREFIXES)


# ---------------------------------------------------------------------------
# Reading a switch by logging in (only where SNMP couldn't)
# ---------------------------------------------------------------------------
def with_config(read, outputs):
    """Add the voice VLANs to aps.read_from_outputs()'s read, from the switch's config. Only VLAN numbers are kept."""
    text, vendor = outputs.get("config") or "", read["type"]
    ents = configchange.entries(text, vendor)
    heads = portcopy.headers(ents)
    read["voice_ok"] = bool(heads) and vendor != "aruba_mas"          # an Aruba keeps it in a profile, somewhere else
    read["vlans"] = re.findall(r"(?m)^\s*(\d{1,4})\s+\S", outputs.get("vlans") or "")
    if not read["voice_ok"]:
        return read
    policies = portdocs.parse_network_policies(text)
    voice_id = re.search(r"(?im)^\s*voice vlan id (\d+)", text)
    for name, info in read["ports"].items():
        hits = portcopy.find_port(heads, name)
        prof = topology.parse_profile(portcopy.lines_of(ents, hits[0]) if hits else [], voice_id.group(1) if voice_id else "")
        info["voice_vlan"] = prof["voice_vlan"] or policies.get(prof["network_policy"], "")
        if vendor == "dell_powerconnect":
            trunk = prof["mode"] == "trunk"
            info["vlan"] = "trunk" if trunk else prof["access_vlan"] or prof["native_vlan"]
            info["tagged"] = sorted(topology.vlan_set(prof["tagged"]), key=int) if trunk else []
    return read


def read_login(switch, login, timeout=20):
    """Never raises: a switch that can't be logged into comes back with its problem. show commands only."""
    try:
        more = {"config": ("show running-config",), "vlans": portcopy.VLAN_COMMANDS[switch["type"]]}
        outputs = aps.collect_cli(switch, login, timeout, more)
        return with_config(aps.read_from_outputs(switch, outputs), outputs)
    except Exception as exc:                                   # noqa: BLE001
        read = aps.switch_read(switch, {"problem": sw.friendly_error(exc)})
        read["read_by"] = "Login"
        return read


def needs_login(read):
    # (not a Nexus: it has no desk ports, and the core isn't logged into just for this)
    return aps.needs_login(read) or (not read.get("voice_ok") and read["type"] != "cisco_nxos")


# ---------------------------------------------------------------------------
# Finding the phones
# ---------------------------------------------------------------------------
def _number(vlan):
    """A real VLAN number as text, or ''. (Cisco says 0, 4095 and 4096 for "no tag", "untagged" and "none".)"""
    vlan = str(vlan or "").strip()
    return vlan if vlan.isdigit() and 1 <= int(vlan) <= 4094 else ""


def phone_from(nb, prefixes):
    """What one neighbor is: a phone {"name", "mac", "ip", "model", "found", "sure"}, "other" (another maker's phone) or None."""
    dev = lldp._device(nb)
    name = lldp._blank(nb.get("name"))
    about = " ".join(lldp._blank(nb.get(k)) for k in ("platform", "model"))
    named = bool(_AVAYA_NAME.match(name))
    if nb["kind"] not in ("phone", "other") and not named:
        return None                                            # a switch, an access point or a computer
    sure = named or "avaya" in f"{name} {about}".lower() or aps.prefix_of(dev["mac"]) in prefixes
    if not sure and nb["kind"] != "phone":
        return None
    if not sure and (_OTHER_MAKER.search(name) or _OTHER_MAKER.search(about)):
        return "other"
    return {"name": "" if dev["name"] in (dev["mac"], dev["ip"], dev["model"], "(no name)") else dev["name"], "mac": dev["mac"],
            "ip": dev["ip"], "model": dev["model"], "found": f"said so over {dev['found_by']}", "sure": sure}


def find_phones(reads, listed, prefixes, busy=40):
    """({(address, port key): [phone]}, how many phones of other makers were left out)."""
    by_ip = {s["address"]: s.get("name") or s["address"] for s in listed}
    names = ({(s.get("name") or "").lower() for s in listed} | {r["name"].lower() for r in reads}) - {""}
    arp, found, links, others = {}, defaultdict(list), set(), 0
    for r in reads:
        arp.update(r["arp"])
    good = [r for r in reads if not r["problem"]]
    for r in good:
        by_port = defaultdict(list)
        for nb in r["neighbors"]:
            by_port[analyzer.match_key(nb["local"])].append(nb)
        for key, heard in by_port.items():
            for nb in lldp.merge(heard):
                phone = phone_from(nb, prefixes)
                if phone == "other":
                    others += 1
                elif phone:
                    found[(r["address"], key)].append(phone)
                elif nb["kind"] == "network" or nb["ip"] in by_ip or network.short_name(lldp._blank(nb["name"])).lower() in names:
                    links.add((r["address"], key))
    # The prefix of a phone that said it's an Avaya finds the quiet ones like it
    looking = set(prefixes) | {aps.prefix_of(p["mac"]) for here in found.values() for p in here if p["sure"]} - {""}
    for r in good:
        ports = {analyzer.match_key(n): i for n, i in r["ports"].items()}
        per_port, seen = defaultdict(set), defaultdict(set)
        for m in r["macs"]:
            key = analyzer.match_key(m["port"])
            per_port[key].add(m["mac"])
            seen[(key, m["mac"])].add(_number(m.get("vlan")))
        for key, macs in per_port.items():
            here = found.get((r["address"], key), [])
            info = ports.get(key)
            if info is None or (r["address"], key) in links:
                continue
            for p in here:
                if not p["mac"]:                               # it didn't say its MAC address: take the one with its IP
                    p["mac"] = next((m for m in sorted(macs) if p["ip"] and arp.get(m) == p["ip"]), "")
            if len(macs) <= busy and not portdesc._is_trunk(info, [{"kind": "phone"}] if here else []):
                for mac in sorted(macs - {p["mac"] for p in here}):
                    if aps.prefix_of(mac) in looking:
                        found[(r["address"], key)].append({"name": "", "mac": mac, "ip": "", "model": "", "found": "found by its MAC address",
                                                           "sure": True})
            for p in found.get((r["address"], key), []):
                p["vlans"] = sorted(seen[(key, p["mac"])] - {""}, key=int) if p["mac"] else []
                p["ip"] = p["ip"] or arp.get(p["mac"], "")
    return {k: v for k, v in found.items() if v and k not in links}, others


def usual_vlan(read):
    """The voice VLAN most of this switch's ports use, or ''."""
    count = Counter()
    for info in read["ports"].values():
        tagged = info.get("tagged") or []
        vlan = _number(info.get("voice_vlan")) or (_number(tagged[0]) if len(tagged) == 1 else "")
        count.update([vlan] if vlan else [])
    return sorted(count, key=lambda v: (-count[v], int(v)))[0] if count else ""


def judge(info, phones, usual, voice_ok, phone_vlan="", macs_whole=True):
    """(state, voice VLAN, why) for one port. usual: this switch's voice VLAN; phone_vlan: that, or else its building's.
    macs_whole: the whole MAC table was read, so a phone that isn't seen in the voice VLAN really isn't there."""
    own, tagged = str(info.get("vlan") or ""), [str(v) for v in info.get("tagged") or []]
    seen = {v for p in phones for v in p.get("vlans", [])}
    voice = _number(info.get("voice_vlan"))
    if not voice and tagged:                                   # a Dell or Aruba: the voice VLAN is the tagged one
        voice = tagged[0] if len(tagged) == 1 else next((v for v in tagged if v in seen or v == usual), "")
        if not voice:
            return UNKNOWN, "", f"It carries VLANs {', '.join(tagged[:6])} tagged. Check that one of them is for phones."
    if voice:
        if macs_whole and seen and voice not in seen:
            return UNUSED, voice, (f"The port has voice VLAN {voice}, but the phone was only seen in VLAN {', '.join(sorted(seen, key=int))}. "
                                   "Restart the phone (tick it). If that doesn't help, check that LLDP is on (lldp run on a Catalyst).")
        return OK, voice, f"Most ports on this switch use {usual}." if usual and voice != usual else ""
    if own == "trunk":
        return UNKNOWN, "", "It's a trunk port, so it isn't set up like a desk port. Check it by hand."
    away = sorted(seen - {own}, key=int) if _number(own) else []
    if away:
        return OK, away[0], f"The phone is in VLAN {away[0]}, not the port's own, so something else sets it (a network-policy profile, say)."
    if not voice_ok:
        return UNKNOWN, "", "The voice VLANs couldn't be read on this switch."
    if phone_vlan and own == phone_vlan:
        return SAME, "", f"No voice VLAN, but the port itself is in VLAN {own}, which is the phone VLAN. The phone works. A computer behind it would be in that VLAN too."
    return MISSING, "", ""


def _about(p):
    first = p["name"] or p["mac"] or p["ip"] or "no name"
    more = [x for x in (p["model"], p["mac"] if p["mac"] != first else "", p["ip"] if p["ip"] != first else "",
                        f"seen in VLAN {', '.join(p['vlans'])}" if p.get("vlans") else "", p["found"]) if x]
    return f"{'Avaya phone' if p['sure'] else 'Phone, maker not known'} {first} ({', '.join(more)})"


def rows_for(reads, listed, prefixes, busy=40):
    """(one row per port with a phone, notes)."""
    found, others = find_phones(reads, listed, prefixes, busy)
    usual = {r["address"]: usual_vlan(r) for r in reads}
    by_building = defaultdict(Counter)
    for r in reads:
        if usual[r["address"]] and r["building"]:
            by_building[r["building"]][usual[r["address"]]] += 1
    rows, notes = [], []
    for r in reads:
        if r["problem"]:
            continue
        own = usual[r["address"]]
        near = by_building[r["building"]].most_common(1)[0][0] if not own and by_building.get(r["building"]) else ""
        here = 0
        for name, info in r["ports"].items():
            phones = found.get((r["address"], analyzer.match_key(name)))
            if not phones:
                continue
            here += 1
            state, voice, why = judge(info, phones, own, r.get("voice_ok"), own or near,
                                      r["macs_ok"] and not r["mac_problem"])
            suggested = ""
            if state == MISSING:
                suggested = own or (near if near in r.get("vlans", []) else "")
                why = (f"Other ports on this switch use voice VLAN {own}." if own else
                       f"No port on this switch has one. Other switches in the building use {near}"
                       + ("." if suggested else ", but this switch doesn't seem to have that VLAN.") if near else
                       "No port on this switch has a voice VLAN, so type the right one.")
                if r["type"] not in FIXABLE:
                    why += " " + BY_HAND
            up = info["status"] if "status" in info else lldp.status_word(
                "up" if info.get("oper") == "up" else "disabled" if info.get("admin") == "down" else "down" if info.get("oper") else "")
            rows.append({"address": r["address"], "switch": r["name"], "type": r["type"], "building": r["building"], "location": r["location"],
                         "port": name, "description": info.get("description", ""), "status": up, "vlan": str(info.get("vlan") or ""),
                         "voice": voice, "suggested": suggested, "state": state, "result": STATES[state], "why": why,
                         "on_port": "; ".join(_about(p) for p in phones), "phones": len(phones), "read_by": r.get("read_by", "SNMP"),
                         "fix": state == MISSING and r["type"] in FIXABLE})
        where = f"{r['name']} ({r['address']})"
        if here and r["type"] == "cisco_ios" and not any(nb.get("source") == "LLDP" for nb in r["neighbors"]):
            notes.append(f"{where}: nothing was heard over LLDP. An Avaya phone learns its voice VLAN over LLDP (or from DHCP), so make sure "
                         "\"lldp run\" is on.")
        if r["mac_problem"] or not r["macs_ok"]:
            notes.append(f"{where}: the MAC address table was only partly read, so a phone that doesn't announce itself may be missing. "
                         + r["mac_problem"])
        if here and not r.get("voice_ok"):
            notes.append(f"{where}: its voice VLANs couldn't be read, so its ports with a phone may say \"Can't tell\".")
        if r.get("notes_login"):
            notes.append(f"{where}: logging in didn't work either: {r['notes_login']}")
    if others:
        notes.append(f"{others} phone{'' if others == 1 else 's'} of another make (Cisco, say) left out.")
    rows.sort(key=lambda r: (r["building"].lower(), analyzer.port_key(r["switch"]), r["address"], analyzer.port_key(r["port"])))
    return rows, notes


# ---------------------------------------------------------------------------
# Adding the voice VLAN (Cisco Catalyst)
# ---------------------------------------------------------------------------
def line_for(vlan):
    return f"switchport voice vlan {vlan}"


def _in_the_way(lines, vlan):
    """Why the voice VLAN shouldn't go on this port, from its config. '' when it's fine."""
    text = [" ".join(t.lower().split()) for t in lines]
    has = next((t for t in text if t.startswith("switchport voice vlan")), "")
    if has:
        return f"already has \"{has}\""
    if any(t.startswith("network-policy ") for t in text):
        return "gets its voice VLAN from a network-policy profile"
    if any(t.startswith("channel-group ") for t in text):
        return "is part of a bundle"
    if "no switchport" in text or any(t.startswith("ip address ") for t in text):
        return "is a routed port"
    if "switchport mode trunk" in text:
        return "is a trunk"
    if f"switchport access vlan {vlan}" in text:
        return f"is in VLAN {vlan} itself, so that can't be its voice VLAN too"
    if "switchport port-security" in text:
        limit = next((int(m.group(1)) for m in (re.match(r"switchport port-security maximum (\d+)$", t) for t in text) if m), 1)
        if limit < 3:                                          # the phone counts in both VLANs, and then the computer
            return (f"has port security for {limit} device{'' if limit == 1 else 's'}. A phone and a computer need 3 (the phone counts in "
                    "both VLANs), or the port could shut down. Raise \"switchport port-security maximum\" first")
    return ""


def plan_add(picks):
    """For configchange.change_one. picks: [{"port", "vlan"}]."""
    def plan(ents):
        heads, todo, bad = portcopy.headers(ents), [], []
        for p in picks:
            header = portdesc._header(heads, p["port"])
            lines = portcopy.lines_of(ents, header) if header else []
            if not header:
                bad.append(f"{p['port']} couldn't be found in its config")
            elif line_for(p["vlan"]) in [" ".join(t.lower().split()) for t in lines]:
                continue
            else:
                why = _in_the_way(lines, p["vlan"])
                if why:
                    bad.append(f"{p['port']} {why}")
                else:
                    todo.append((header, p["port"], line_for(p["vlan"])))
        if bad:
            return {"state": "problem", "detail": "; ".join(bad) + ". Nothing was sent to this switch. Untick "
                                                  + ("that port" if len(bad) == 1 else "those ports") + " to do the others."}
        if not todo:
            return {"state": "nochange", "detail": "These ports already have that voice VLAN. Nothing was sent."}

        def check(after, gone):
            wrong = [port for header, port, line in todo if line not in portcopy.lines_of(after, header)]
            if wrong:
                return f"{', '.join(wrong)} didn't get the voice VLAN."
            return f"{len(gone)} other line{'' if len(gone) == 1 else 's'} went too." if gone else ""
        return {"lines": [x for header, _port, line in todo for x in (header, line, "exit")], "check": check}
    return plan


# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------
def page_data(reads, listed, prefixes, scope, busy=40, created=None):
    rows, notes = rows_for(reads, listed, prefixes, busy)
    failed = [{"address": r["address"], "name": r["name"], "problem": r["problem"]} for r in reads if r["problem"]]
    count = Counter(r["state"] for r in rows)
    return {"created": (created or datetime.now()).strftime("%Y-%m-%d %H:%M"), "scope": scope, "rows": rows,
            "counts": {s: count[s] for s in STATES}, "phones": sum(r["phones"] for r in rows), "notes": notes, "failed": failed,
            "vlans": {r["address"]: r.get("vlans", []) for r in reads}, "read": len(reads) - len(failed)}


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
    with open(folder / "phones.csv", "w", encoding="utf-8-sig", newline="") as f:      # BOM: Excel reads UTF-8
        f.write(csv_text(data["rows"]))
    (folder / "data.json").write_text(json.dumps(data), encoding="utf-8")
    run = {k: data[k] for k in ("created", "scope", "counts", "phones", "failed")}
    run.update(switches=data["read"], ports=len(data["rows"]))
    (folder / "run.json").write_text(json.dumps(run, indent=2), encoding="utf-8")
    return folder


def run_job(job, chosen, listed, snmp, settings, out_dir, debug_dir, scope, busy=40, learn=None, logins=None):
    job.state = "running"
    try:
        reads = aps.read_all(job, f"Looking for Avaya phones on {scope}...", chosen, snmp, settings, debug_dir, logins, needs=needs_login,
                             about=portdesc._read_line, login_read=read_login)
        if job.stop_requested.is_set():
            job.state = "stopped"
            job.log("Stopped. Nothing was saved.", "warn")
            return
        data = page_data(reads, listed, prefixes_from(settings), scope, busy)
        job.report_file = save_run(out_dir, data)
        analyzer.share_learned(job, learn, {r["address"]: {"name": r["hostname"], "location": r["snmp_location"]} for r in reads})
        c = data["counts"]
        said = ", ".join(f"{STATES[s].lower()}: {c[s]}" for s in STATES if c[s])
        job.log(f"Done. {len(data['rows'])} port{'' if len(data['rows']) == 1 else 's'} with a phone" + (f" ({said})." if said else ".")
                + (f" {len(data['failed'])} switch(es) couldn't be read." if data["failed"] else ""), "done")
        job.state = "done"
    except Exception as exc:                                   # noqa: BLE001
        job.state = "failed"
        job.log(f"The run stopped with an error: {sw.friendly_error(exc)}", "error")


# ---------------------------------------------------------------------------
# A made-up building (/voice/demo), so the page can be seen without reading anything
# ---------------------------------------------------------------------------
def _phone(local, mac, model="9611G"):
    return {"local": local, "source": "LLDP", "name": "AVX" + mac.replace(".", "")[-6:].upper(), "chassis": mac, "port": mac, "ip": "", "caps": "B, T",
            "platform": "", "model": model, "kind": "phone"}


def _read(address, name, ports, neighbors, macs, vendor="cisco_ios", vlans=("1", "20", "120"), problem=""):
    return {"address": address, "name": name, "type": vendor, "building": "M Building", "location": "", "snmp_location": "", "hostname": name,
            "problem": problem, "ports": ports, "neighbors": neighbors, "macs": [{"mac": m, "vlan": v, "port": p} for p, m, v in macs],
            "arp": {}, "lldp_ok": True, "macs_ok": True, "mac_problem": "", "voice_ok": not problem, "vlans": list(vlans), "read_by": "SNMP"}


def demo_reads():
    port = portdesc._port
    up = portdesc._nb("Te1/1/1", "M-DIST-1", "TenGigabitEthernet1/0/1")
    return [
        _read("10.0.40.11", "M1-IDF", {
            "Gi1/0/1": port("Room M101"), "Gi1/0/2": port("Room M102", voice=""), "Gi1/0/3": port("Room M103", voice=""),
            "Gi1/0/4": port("Front desk"), "Gi1/0/5": port("Hallway phone", vlan="120", voice=""), "Te1/1/1": port("UPLINK", "trunk", "")},
            [_phone("Gi1/0/1", "ccf9.54aa.0001"), _phone("Gi1/0/2", "ccf9.54aa.0002"), _phone("Gi1/0/4", "ccf9.54aa.0004", "J179"), up],
            [("Gi1/0/1", "ccf9.54aa.0001", 120), ("Gi1/0/2", "ccf9.54aa.0002", 20), ("Gi1/0/3", "c81f.eaaa.0003", 20),
             ("Gi1/0/4", "ccf9.54aa.0004", 20), ("Gi1/0/5", "c81f.eaaa.0005", 120), ("Te1/1/1", "ccf9.54aa.0009", 120)]),
        _read("10.0.40.12", "M2-IDF", {"1/g7": dict(port("Room M210", voice="")), "1/g8": dict(port("Room M211", "trunk", ""), tagged=["120"])}, [],
              [("1/g7", "b4b0.17aa.0007", 20), ("1/g8", "b4b0.17aa.0008", 120)], "dell_powerconnect"),
        _read("10.0.40.14", "M4-IDF", {}, [], [], problem="No answer from 10.0.40.14 over SNMP. Is this PC allowed in its SNMP access list?")]


def run_demo():
    data = page_data(demo_reads(), [], DEFAULT_PREFIXES, "a made-up building", created=datetime(2026, 12, 29, 10, 30))
    data["demo"] = True
    return data
