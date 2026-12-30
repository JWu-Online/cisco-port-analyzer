"""
Replace a switch: read an old Dell PowerConnect (5500 series) as if it were a Catalyst.

facts_from() gives the same facts moveswitch.facts_from does, so replaceswitch.py treats both the same. Its `_text` is a
config in Cisco's words made from the Dell's one: name, VLANs, ports, address, gateway and location, and nothing else (so no
passwords). What has no Cisco word for it is in `_manual`, for the "by hand" list. Nothing is dropped without being there.

Which VLANs a trunk carries comes from `show vlan`, what the switch really does, because a Dell's config only says what was
added to or removed from a default. Only reads (show commands).
"""

import re

import analyzer
import configchange as cc
import lldp
import moveswitch as mv
import switches as sw
import topology
from server.store import mask_secrets

COMMANDS = {"vlans": "show vlan", "system": "show system", "status": "show interfaces status",
            "descriptions": "show interfaces description", "lldp": "show lldp neighbors"}
LONG = {"gi": "GigabitEthernet", "te": "TenGigabitEthernet", "fa": "FastEthernet"}
_PORT = re.compile(r"(?i)^(gi|te|fa)(\d+/\d+/\d+)$")
_ALLOWED = re.compile(r"(?i)^switchport (?:trunk|general) allowed vlan\b")
_NOTHING = re.compile(r"(?i)^(?:negotiation|power inline auto|switchport trunk native vlan 1|no shutdown)$")
_DEFAULT_ROUTE = re.compile(r"(?i)^ip (?:default-gateway|route 0\.0\.0\.0(?: 0\.0\.0\.0| ?/0))\s+(\d+(?:\.\d+){3})\b")
_ADDRESS = re.compile(r"(?i)^ip address (\d+(?:\.\d+){3})\s*(/\d{1,2}|\d+(?:\.\d+){3})\b")
_BOILER = re.compile(r"(?i)^(?:config-file-header|hostname|vlan database|voice vlan id|snmp-server location|file ssd|ssd|void|@)(?:\s|$)")


def _words(text, most=200):
    """Words a Cisco takes on any line: no quotes, question marks or accents."""
    return " ".join(re.sub(r'[^\x20-\x7e]|["?]', "", text).split())[:most]


def _top(text):
    """The config without the lines a newer firmware puts around it (they have a hash in them), and with its ports called
    what the app calls them: "interface port-channel 1" -> "interface Po1"."""
    text = re.sub(r"(?im)^(\s*interface\s+(?:range\s+)?)(.+)$", lambda m: m.group(1) + _header(m.group(2)), text)
    out, skip = [], ""
    for ln in text.replace("\r", "").split("\n"):
        low = ln.strip().lower()
        if low.startswith("config-file-header"):
            skip = "@"
        elif low.startswith("ssd-control-start"):
            skip = "ssd-control-end"
        elif skip:
            skip = "" if low.startswith(skip) else skip
        else:
            out.append(ln)
    return "\n".join(out) if not skip else text


def _header(name):
    if re.match(r"(?i)vlan\b", name.strip()):
        return name
    return re.sub(r"(?i)([a-z]) +(?=\d)", r"\1", re.sub(r"(?i)port-channel", "Po", name)).strip()


def _mask(bits):
    n = int(bits)
    return ".".join(str((0xFFFFFFFF << (32 - n) & 0xFFFFFFFF) >> s & 255) for s in (24, 16, 8, 0)) if n <= 32 else ""


def _vlans(text, ents, shown):
    """[{"id", "name"}]: the ones the config makes and the ones `show vlan` lists. Two can't share a name on a Cisco."""
    names, _untagged, _tagged = topology.parse_dell_vlans(shown)
    ids = {int(m) for m in re.findall(r"(?m)^[ \t]*(\d{1,4})[ \t]+\S", shown)}
    for path, t in ents:
        if path and path[0].lower() == "vlan database":
            m = re.match(r"(?i)^vlan ([\d,\- ]+)", t)
            ids |= {int(n) for n in topology.vlan_set([m.group(1)])} if m else set()
        m = re.match(r"(?i)^interface vlan (\d+)$", path[0]) if path else None
        if m and re.match(r"(?i)^name \S", t):
            names[m.group(1)] = t.split(None, 1)[1]
    out, taken = [], {"default"}
    for n in sorted(i for i in ids | {int(k) for k in names} | {1} if 1 <= i <= 4094):
        name = re.sub(r"[^A-Za-z0-9_./&-]+", "-", _words(names.get(str(n), ""))).strip("-")[:32]
        if name and name.lower() in taken:
            name = f"{name[:27]}-{n}"
        taken.add(name.lower())
        out.append({"id": n, "name": "default" if n == 1 else name or f"VLAN{n:04d}"})
    return out


def port_lines(lines, voice, untagged, tagged, every):
    """One port in Cisco's words: (its lines, its VLAN or "trunk", [lines left out], [what to know]).
    untagged, tagged: its VLANs in `show vlan`. every: all VLANs of the switch (both sets of text)."""
    prof = topology.parse_profile(lines, voice)
    out, left, know = [], [], []
    if prof["description"]:
        said = _words(prof["description"])
        out += [f"description {said}"] if said else []
    odd = next((t for t in prof["other"] if re.match(r"(?i)^switchport mode ", t)), None)
    settled = bool(untagged or tagged)
    vlan = ""
    if odd:                                                    # customer (Q-in-Q) and the like
        know.append("mode")
        left += [t.strip() for t in lines if re.match(r"(?i)^\s*switchport ", t) and t.strip() not in prof["other"]]
    elif prof["mode"] == "trunk":
        vlan = "trunk"
        native = prof["native_vlan"] or (next(iter(untagged)) if len(untagged) == 1 else "1")
        if prof["general"]:
            know.append("general")
            own = topology.vlan_set(prof["untagged"])
            if own - {native}:
                know.append("untagged")
            carries = topology.vlan_set(prof["allowed"]) or untagged | tagged
        else:
            carries = untagged | tagged if settled else topology.vlan_set(prof["allowed"])
            if not settled and any(_ALLOWED.match(t.strip()) for t in lines):
                know.append("unsettled")
        out.append("switchport mode trunk")
        if native != "1":
            out.append(f"switchport trunk native vlan {native}")
        said = any(_ALLOWED.match(t.strip()) for t in lines)
        if carries and (said or settled and carries != every):
            out.append("switchport trunk allowed vlan " + mv._ranges(int(v) for v in carries))
    else:
        vlan = prof["access_vlan"] or (next(iter(untagged)) if len(untagged) == 1 else "1")
        out.append("switchport mode access")
        if vlan != "1":
            out.append(f"switchport access vlan {vlan}")
        phone = prof["voice_vlan"] or (voice if voice in tagged else "")
        if phone and phone != vlan:
            out.append(f"switchport voice vlan {phone}")
        elif voice:
            know.append("voice")
        if tagged - {phone, vlan}:
            know.append("tagged")
        if prof["portfast"]:
            out.append("spanning-tree portfast")
        else:
            know.append("portfast")
    if prof["bpduguard"]:
        out.append("spanning-tree bpduguard enable")
    for t in prof["other"]:
        low = " ".join(t.lower().split())
        group = re.fullmatch(r"channel-group (\d+) mode (on|auto)", low)
        if group:                                              # a Dell's "auto" is LACP, which a Cisco calls active
            out.append(f"channel-group {group.group(1)} mode {'active' if group.group(2) == 'auto' else 'on'}")
        elif low == "power inline never" or re.fullmatch(r"speed (?:10|100|1000)|duplex (?:full|half)", low):
            out.append(low)
        elif not (_NOTHING.match(low) or _ALLOWED.match(low) and settled):
            left.append(t)
    if prof["shutdown"]:
        out.append("shutdown")
    return out, vlan, left, know


def _names(ports):
    """['Gi1/0/3', 'Gi1/0/6', 'Gi1/0/7'] -> 'Gi1/0/3, Gi1/0/6-7'."""
    out = []
    for p in ports:
        head, n = re.match(r"(.*?)(\d+)$", p).groups()
        if out and out[-1][0] == head and out[-1][2] == int(n) - 1:
            out[-1][2] = int(n)
        else:
            out.append([head, int(n), int(n)])
    return ", ".join(f"{h}{a}" if a == b else f"{h}{a}-{b}" for h, a, b in out)


def facts_from(switch, text, outputs):
    text = _top(text)
    ents = cc.entries(text, "dell_powerconnect")
    top = [t for p, t in ents if not p]
    conf = {k: [ln.strip() for ln in v["lines"]] for k, v in topology.parse_interface_configs(text).items()}
    shown = outputs["vlans"]
    _n, untagged, tagged = topology.parse_dell_vlans(shown)
    vlans = _vlans(text, ents, shown)
    every = {str(v["id"]) for v in vlans}
    voice = next((m.group(1) for m in (re.match(r"(?i)^voice vlan id (\d+)$", t) for t in top) if m), "")
    system = topology.parse_dell_system(outputs["system"])
    seen = {topology.normalize_intf(p["port"]): p for p in lldp.document(switch, outputs)["ports"]}
    names = sorted({n for n in list(seen) + list(conf) if _PORT.match(n)}, key=analyzer.port_key)

    # ---- the ports ----
    body, vlan_of, ports, uplinks, left, know, used = {}, {}, [], [], {}, {}, {}
    channels = sorted({n for n in conf if re.fullmatch(r"(?i)po\d+", n)}, key=analyzer.port_key)
    wanted = {f"Po{m.group(1)}" for n in names for m in (re.match(r"(?i)^channel-group (\d+)", t) for t in conf.get(n, [])) if m}
    for n in [c for c in channels if c in wanted] + sorted(wanted - set(channels)) + names:
        got, vlan, out, notes = port_lines(conf.get(n, []), voice, untagged.get(n, set()), tagged.get(n, set()), every)
        group = next((t for t in got if t.startswith("channel-group ")), "")
        if group:                                              # on a Cisco each port of a bundle needs the bundle's own VLANs
            bundle = f"Po{group.split()[1]}"
            got = [t for t in got if not t.startswith(("switchport ", "spanning-tree "))]
            keep = [t for t in body[bundle] if t.startswith("switchport ")]
            got = got[:1] + keep + got[1:] if got[0].startswith("description ") else keep + got
            vlan, notes = vlan_of[bundle], []
        elif n.startswith("Po"):
            got = [t for t in got if t != "spanning-tree portfast"]
            notes = [k for k in notes if k not in ("portfast", "voice")]
        body[n], vlan_of[n] = got, vlan
        for t in out:
            left.setdefault(t, []).append(n)
        for k in notes:
            know.setdefault(k, []).append(n)
        if n.startswith("Po"):
            continue
        here = seen.get(n, {})
        ports.append({"port": n, "status": here.get("status", ""), "vlan": vlan})
        for m in (re.match(r"switchport (?:access|voice) vlan (\d+)$", t) for t in got):
            if m:
                used[int(m.group(1))] = used.get(int(m.group(1)), 0) + 1
        heard = next((d for d in here.get("neighbors", []) if d["kind"] == "network"), None)
        if heard or vlan == "trunk":
            uplinks.append({"port": n, "header": f"interface {_full(n)}", "status": here.get("status", ""), "heard": heard["name"] if heard else ""})
    for v in vlans:
        v["ports"] = used.get(v["id"], 0)
    unknown = [(t, p[0]) for p, t in ents if p and re.match(r"(?i)^interface\b", p[0]) and not re.match(r"(?i)^interface vlan \d+$", p[0])
               and not all(topology.normalize_intf(x) in body for x in analyzer.expand_ports(re.sub(r"(?i)^interface\s+(?:range\s+)?", "", p[0])) or ["?"])]

    # ---- the address ----
    addresses, svi, extra = [], {}, []
    for path, t in ents:
        m = re.match(r"(?i)^interface vlan (\d+)$", path[0]) if path else None
        if not m or re.match(r"(?i)^name\b", t):
            continue
        a = _ADDRESS.match(t)
        mask = (_mask(a.group(2)[1:]) if a.group(2).startswith("/") else a.group(2)) if a else ""
        if a and mask:
            addresses.append({"where": f"Vlan{m.group(1)}", "ip": a.group(1), "mask": mask})
            svi.setdefault(m.group(1), []).append(f"ip address {a.group(1)} {mask}")
        else:
            extra.append((path[0], t))
    host = switch["address"].split(":")[0]
    mine = [a for a in addresses if a["ip"] == host] or (addresses if len(addresses) == 1 else [])
    home = int(mine[0]["where"][4:]) if len(mine) == 1 else 0
    gateways = list(dict.fromkeys(m.group(1) for m in map(_DEFAULT_ROUTE.match, top) if m))
    hostname = _words(next((t.split(None, 1)[1] for t in top if re.match(r"(?i)hostname \S", t)), system["hostname"])).replace(" ", "-")
    location = _words(next((t.split(None, 2)[2] for t in top if re.match(r"(?i)snmp-server location \S", t)), "")).replace("\\", "")

    # ---- the same switch in Cisco's words ----
    lines = ["version 0", f"hostname {hostname or 'switch'}"]
    for v in vlans:
        if v["id"] != 1:
            lines += [f"vlan {v['id']}"] + ([] if v["name"] == f"VLAN{v['id']:04d}" else [f" name {v['name']}"]) + ["!"]
    for n, got in body.items():
        lines += [f"interface {_full(n)}"] + [" " + t for t in got] + ["!"]
    for n, got in svi.items():
        lines += [f"interface Vlan{n}"] + [" " + t for t in got] + ["!"]
    lines += [f"ip default-gateway {g}" for g in gateways] + ([f"snmp-server location {location}"] if location else []) + ["end"]

    return {"address": switch["address"], "name": switch.get("name") or "", "protocol": switch["protocol"], "vendor": "dell", "hostname": hostname,
            "location": location, "model": system["model"] or "Dell PowerConnect", "management": mine[0] if len(mine) == 1 else None, "addresses": addresses,
            "gateways": gateways, "vlans": vlans, "ports": ports, "sticky": 0,
            "uplinks": sorted(uplinks, key=lambda u: (not u["heard"], u["status"] != "connected", bool(home and mv._carries(body[u["port"]], home)), analyzer.port_key(u["port"]))),
            "_text": "\n".join(lines) + "\n", "_manual": _by_hand(ents, left, know, extra + unknown, voice, bool(untagged or tagged))}


def _full(name):
    m = _PORT.match(name)
    return LONG[m.group(1).lower()] + m.group(2) if m else f"Port-channel{name[2:]}"


def _by_hand(ents, left, know, extra, voice, settled):
    """[(what, [(line, where)], what to do, the warning or "")]."""
    out = []

    def note(key, what, todo, warning):
        if know.get(key):
            out.append((what, [(_names(know[key]), "")], todo, warning.format(_names(know[key])) if warning else ""))
    if not settled:
        out.append(("The Dell's VLAN table", [], "Compare each trunk's VLANs with the Dell before the swap.",
                    "The app couldn't read which ports are in which VLAN (show vlan), so the ports' VLANs come from the config only. Check the trunks."))
    note("mode", "Ports in a mode a Cisco doesn't have the same way", "Set these up by hand: only their description was copied.", "Set up by hand, because the app can't translate the mode: {}.")
    note("general", "Dell \"general\" ports, made trunks", "Check that these carry the VLANs they should.",
         "A Cisco has no \"general\" mode, so a port with more than one VLAN becomes a trunk. Check: {}.")
    note("untagged", "Ports with more than one VLAN untagged", "A Cisco sends only the native VLAN untagged, so the device on them may need another setup.",
         "More than one VLAN is untagged, and a Cisco can only do one: {}.")
    note("tagged", "Desk ports that also carried a tagged VLAN", "Make them trunks if the device on them needs that VLAN.", "Desk ports that also carried a tagged VLAN, which an access port can't. Check: {}.")
    note("unsettled", "Trunks whose VLANs come from the config", "Compare them with the Dell.", "")
    note("voice", "Desk ports with no voice VLAN", f"A Dell can put a phone in the voice VLAN ({voice}) by itself. A Cisco can't: the port has to have it. After the swap, run Voice VLAN check.",
         "No voice VLAN on {}. If there are phones there, run Voice VLAN check after the swap." if voice else "")
    note("portfast", "Desk ports with no portfast", "On a Cisco these wait about 30 seconds before they work, each time something is plugged in. Type \"spanning-tree portfast default\" on the new switch to skip that on all desk ports.", "")
    if left:
        out.append(("Dell port settings the app doesn't translate", [(t, _names(where)) for t, where in left.items()], "Set them up the Cisco way if they're still needed.", ""))
    rest = [(t, " > ".join(p)) for p, t in ents
            if not re.match(r"(?i)^interface\b", p[0] if p else t) and not _BOILER.match(p[0] if p else t) and not _DEFAULT_ROUTE.match(t)] + [(t, h) for h, t in extra]
    if rest:
        out.append(("Other settings of the Dell, not copied", rest, "They're in Dell's words. Check that the new switch's standard setup covers them (logins, SNMP, time, access lists).", ""))
    return [(what, [(mask_secrets(t), mask_secrets(where)) for t, where in found], todo, warning) for what, found, todo, warning in out]


def read_one(switch, login, timeout):
    """Look at one Dell. Never raises, never changes anything."""
    try:
        conn = cc._connect(switch, login, timeout)
    except Exception as exc:                                   # noqa: BLE001
        return cc._result(switch, "unreachable", sw.friendly_error(exc))
    try:
        text, _ents = cc.read_config(conn, "dell_powerconnect")
        outputs = {}
        for key, command in COMMANDS.items():
            out = conn.send_command(command, read_timeout=cc.CONFIG_TIMEOUT)
            outputs[key] = "" if cc.refused(out[:400]) else out
        facts = facts_from(switch, text, outputs)
        if not facts["ports"]:
            raise ValueError("The app couldn't find this Dell's ports. It knows the PowerConnect 5500 series (5524, 5548), whose ports are called gi1/0/1.")
    except Exception as exc:                                   # noqa: BLE001
        return cc._result(switch, "problem", str(exc) if isinstance(exc, ValueError) else sw.friendly_error(exc))
    finally:
        cc._close(conn)
    r = cc._result(switch, "ran", "", facts={k: v for k, v in facts.items() if not k.startswith("_")})
    r["_facts"] = facts
    return r
