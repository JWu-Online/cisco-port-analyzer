"""Config change's Copy ports tool: make ports look like one source port, on the same switch or on others.

Looking comes first and changes nothing: it reads the source port, then each target switch, and works out what would
be sent to each port. The send itself goes through configchange.change_one, which works it out again from the
switch's config at that moment and stops if it isn't what was reviewed.

A target ends up with the source's settings and no leftovers of its own, except what belongs to one port only: its
IP address, the MAC addresses port security learned, and (unless asked to copy it) its description.
Ports in a bundle, routed ports, and ports with another switch on them are never changed.
"""

import re
from collections import Counter

import analyzer
import configchange as cc
import lldp
import switches as sw
from server.store import mask_secrets

MAX_PORTS = 400
VLAN_COMMANDS = {"cisco_ios": ("show vlan brief",), "cisco_nxos": ("show vlan brief",),
                 "dell_powerconnect": ("show vlan",), "aruba_mas": ("show vlan",)}

_ADDRESS = re.compile(r"(?i)^(?:no\s+)?(?:ip|ipv6)\s+address\b")
_LEARNED_MAC = re.compile(r"(?i)^(?:switchport\s+port-security\s+mac-address\s+(?:sticky\s+)?[0-9a-f]{4}\.|mac-address\s)")
_BUNDLE = re.compile(r"(?i)^(?:channel-group|lacp\s+group)\b")
_ROUTED = re.compile(r"(?i)^(?:no\s+switchport$|(?:ip|ipv6)\s+address\s)")
_ALLOWED = re.compile(r"(?i)^switchport\s+trunk\s+allowed\s+vlan\b")
# Settings with one value: sending the new one replaces the old, so the old one isn't taken off first
_ONE_VALUE = re.compile(r"(?i)^(?:switchport\s+(?:access\s+vlan|voice\s+vlan|mode|trunk\s+(?:native\s+vlan|encapsulation))|"
                        r"description|speed|duplex)\b")
# QoS commands of the 2960/3560/3750 that IOS-XE switches (3850, 9300: version 16 and up) don't have
_OLD_QOS = re.compile(r"(?i)^(?:no\s+)?(?:mls\s+qos|srr-queue|priority-queue|queue-set|auto\s+qos)\b")


# ---------------------------------------------------------------------------
# Port names
# ---------------------------------------------------------------------------
def port_id(name):
    """'GigabitEthernet1/0/5', 'gi1/0/5', 'gigabitethernet \"0/0/5\"', 'ethernet g5' -> something to compare."""
    name = name.replace('"', "").strip()
    letters, number = analyzer.match_key(name)
    if not number and " " in name:
        letters, number = analyzer.match_key(name.split()[-1])
    return ("gi" if letters == "ge" else letters), number


def _same_port(a, b):
    return a[1] == b[1] and (a[0].startswith(b[0]) or b[0].startswith(a[0]) if a[1] else a[0] == b[0])


def parse_ports(text):
    """'Gi1/0/5-12, Gi1/0/20' -> (['Gi1/0/5', ...], problem)."""
    out = []
    for part in re.split(r"[,;\n]+", str(text or "")):
        part = re.sub(r"(?i)^\s*(?:interface|int)?\s*(?:range\s+)?", "", part)
        part = re.sub(r"\s*-\s*", "-", re.sub(r"(?<=[A-Za-z])\s+(?=\d)", "", part))
        for token in part.split():
            if token.lower() == "ethernet":                      # Dell: "ethernet g5"
                continue
            m = re.fullmatch(r"([A-Za-z\d/.:]*?)(\d+)(?:-([A-Za-z\d/.:]*?)(\d+))?", token)
            if not m or not re.search("[A-Za-z]", m.group(1)):
                return [], f"\"{token[:40]}\" isn't a port. Type ports like Gi1/0/5-12, Gi1/0/20."
            stem, first, stem2, last = m.groups()
            if last is None:
                last = first
            elif stem2 and not stem.lower().endswith(stem2.lower()):
                return [], f"\"{token[:40]}\" goes from one kind of port or switch to another. Type it as two ranges."
            if int(last) < int(first):
                return [], f"\"{token[:40]}\" goes backwards."
            if int(last) - int(first) >= MAX_PORTS:
                return [], f"That's a lot of ports. Do {MAX_PORTS} or fewer at a time."
            out += [f"{stem}{n}" for n in range(int(first), int(last) + 1)]
    out = list(dict.fromkeys(out))
    if any(analyzer.SKIP_PORTS.match(p) for p in out):
        return [], "Only front ports can be copied, not VLAN interfaces, port-channels or management ports."
    if len(out) > MAX_PORTS:
        return [], f"That's {len(out)} ports. Do {MAX_PORTS} or fewer at a time."
    return out, "" if out else "Type the ports to copy to, like Gi1/0/5-12."


def _short(header):
    name = header[len("interface "):].replace('"', "").strip()
    return analyzer.short_port(name)


def headers(ents):
    """Every 'interface ...' line, physical ports only."""
    return [t for p, t in ents if not p and t.lower().startswith("interface ") and not analyzer.SKIP_PORTS.match(_short(t))]


def find_port(heads, typed):
    """The headers that are this port (one, normally)."""
    want = port_id(typed)
    hits = [h for h in heads if _same_port(port_id(h[len("interface "):]), want)]
    if len(hits) > 1:                                        # TwoGig and TwentyFiveGig both start with Tw
        exact = [h for h in hits if _short(h).lower() == typed.lower() or h[len("interface "):].lower() == typed.lower()]
        hits = exact or hits
    return hits


# ---------------------------------------------------------------------------
# What would be sent
# ---------------------------------------------------------------------------
def _norm(line):
    return re.sub(r"\bportfast edge\b", "portfast", " ".join(line.split()).lower())      # one setting, two spellings


def _version(ents):
    m = next((re.match(r"(?i)^version\s+(\d+)", t) for p, t in ents if not p and t.lower().startswith("version ")), None)
    return int(m.group(1)) if m else 0


def lines_of(ents, header):
    return [t for p, t in ents if p == (header,)]


def _nested(ents, header):
    return any(len(p) > 1 and p[0] == header for p, _t in ents)


def _own(line, want, copy_description):
    """Does this line of the target stay as it is, whatever the source has?"""
    if _ADDRESS.match(line):
        return True
    if _LEARNED_MAC.match(line):                             # they go when the source has no port security at all
        return any(re.match(r"(?i)^switchport\s+port-security\b", w) for w in want)
    if re.match(r"(?i)^description\b", line):
        return not (copy_description and any(re.match(r"(?i)^description\b", w) for w in want))
    return False


def wanted(source_lines, copy_description, drop_qos):
    """(the source's lines to copy, the old QoS lines left out)."""
    out, dropped = [], []
    for line in source_lines:
        if _ADDRESS.match(line) or _LEARNED_MAC.match(line):
            continue
        if re.match(r"(?i)^description\b", line) and not copy_description:
            continue
        (dropped if drop_qos and _OLD_QOS.match(line) else out).append(line)
    return out, dropped


def port_change(have, want, copy_description):
    """(lines to send inside the port, the lines it should have afterwards)."""
    keep = [t for t in have if _own(t, want, copy_description)]
    mine = [t for t in have if t not in keep]
    has, needs = {_norm(t) for t in mine}, {_norm(t) for t in want}
    gone = [t for t in mine if _norm(t) not in needs]
    new = [t for t in want if _norm(t) not in has]
    # A long VLAN list is split over several lines ("allowed vlan add ..."), so it's sent whole or not at all
    lists = [t for t in want if _ALLOWED.match(t)]
    if [_norm(t) for t in lists] != [_norm(t) for t in mine if _ALLOWED.match(t)]:
        gone = [t for t in gone if not _ALLOWED.match(t)]
        new = [t for t in want if t in new or _ALLOWED.match(t)]
        if not lists:
            gone.append("switchport trunk allowed vlan")
    stems = {_norm(m.group(0)) for m in map(_ONE_VALUE.match, new) if m}
    off = []
    for t in reversed(gone):                                 # last one first: port security goes before the mode it needs
        m = _ONE_VALUE.match(t)
        if not (m and _norm(m.group(0)) in stems):
            off.append(cc._negate(t))
    return list(dict.fromkeys(off + new)), keep + want


def _missing_things(ents, want, vlans):
    """Notes about VLANs, access lists, policies and templates the lines name that this switch doesn't have."""
    notes = []
    ids = {m.group(1) for m in (re.match(r"(?i)^switchport\s+(?:access|voice|trunk\s+native)\s+vlan\s+(\d+)$", t) for t in want) if m}
    if ids and not vlans:
        notes.append("The app couldn't read this switch's VLAN list. Check that it has VLAN " + ", ".join(sorted(ids, key=int)) + ".")
    for v in sorted(ids - set(vlans), key=int) if vlans else []:
        notes.append(f"VLAN {v} isn't on this switch. Create it first, or the ports won't work.")
    top = [_norm(t).split() for p, t in ents if not p]
    for pattern, kind, starts in (
            (r"(?i)^service-policy\s+(?:type\s+\S+\s+)?(?:input|output)\s+(\S+)$", "policy", ("policy-map",)),
            (r"(?i)^(?:ip|ipv6|mac)\s+access-group\s+(\S+)", "access list", ("ip", "ipv6", "mac", "access-list")),
            (r"(?i)^source\s+template\s+(\S+)", "template", ("template",))):
        for m in filter(None, (re.match(pattern, t) for t in want)):
            if not any(w[0] in starts and m.group(1).lower() in w[1:] for w in top):
                notes.append(f"The {kind} {m.group(1)} isn't on this switch. Create it first.")
    return list(dict.fromkeys(notes))


def build(source, address, ents, typed, info, copy_description):
    """What copying would do on one switch. source: {"address", "header", "lines", "version"}. info: {"ports":
    lldp.document's ports, "vlans"}. Returns {"items", "skipped", "notes"}; an item with nothing to send is right already."""
    drop = _version(ents) >= 16 > source["version"] > 0
    want, dropped = wanted(source["lines"], copy_description, drop)
    seen = {port_id(p["port"]): p for p in info["ports"]}
    heads, items, skipped = headers(ents), [], []
    for name in typed:
        hits, here = find_port(heads, name), seen.get(port_id(name))
        if not hits and here and port_id(source["header"][len("interface "):])[0] == port_id(name)[0]:
            # Some switches leave a port with no settings out of the config: name it the way the source's is named
            number = port_id(source["header"][len("interface "):])[1]
            if number and number in source["header"]:
                hits = ["interface " + source["header"][len("interface "):].replace(number, port_id(name)[1])]
        why = ""
        if len(hits) != 1:
            why = "matches more than one port: type its full name" if hits else "isn't on this switch"
        else:
            header, have = hits[0], lines_of(ents, hits[0])
            here = here or seen.get(port_id(header[len("interface "):]))
            other = next((n for n in (here or {}).get("neighbors", []) if n["kind"] == "network"), None)
            if address == source["address"] and header == source["header"]:
                why = "is the source"
            elif any(_BUNDLE.match(t) for t in have):
                why = "is in a port-channel"
            elif any(_ROUTED.match(t) for t in have):
                why = "is a routed port"
            elif _nested(ents, header):
                why = "has settings inside settings: do this one by hand"
            elif other:
                why = f"goes to another switch or router ({other['name']})"
        if why:
            skipped.append({"port": name, "why": why})
            continue
        send, final = port_change(have, want, copy_description)
        items.append({"port": _short(header), "header": header, "have": have, "send": send, "final": final,
                      "status": (here or {}).get("status", ""), "heard": [n["name"] for n in (here or {}).get("neighbors", [])]})
    todo = [i for i in items if i["send"]]
    notes = _missing_things(ents, want, info["vlans"]) if todo else []

    def names(ports):
        return ", ".join(p["port"] for p in ports)
    if dropped and todo:
        notes.append("Left out, because this switch's software doesn't have these old QoS commands: " + "; ".join(dropped) + ".")
    off = [i for i in todo if "shutdown" in i["send"]]
    on = [i for i in todo if "no shutdown" in i["send"]]
    if off:
        notes.append(f"The source port is shut down, so this turns off {names(off)}.")
    if on:
        notes.append(f"This turns on {names(on)}, which {'is' if len(on) == 1 else 'are'} shut down now.")
    live = [i for i in todo if i["status"].lower() == "connected"]
    if live:
        notes.append(f"In use now, and may drop for a moment: {names(live)}.")
    trunks = [i for i in live if not i["heard"] and any(re.match(r"(?i)^switchport\s+mode\s+trunk", t) for t in i["have"])]
    if trunks:
        notes.append(f"{names(trunks)} {'is a trunk' if len(trunks) == 1 else 'are trunks'} in use, and nothing said what's "
                     "on the other end. Make sure it isn't an uplink.")
    return {"items": items, "skipped": skipped, "notes": notes}


def to_send(plan):
    out = []
    for i in plan["items"]:
        if i["send"]:
            out += [i["header"]] + i["send"] + ["exit"]
    return out


def reviewed(plan):
    """What the person saw: each port to change, its settings now, and what it would be sent."""
    return [(i["header"], i["have"], i["send"]) for i in plan["items"] if i["send"]]


# ---------------------------------------------------------------------------
# On the switches
# ---------------------------------------------------------------------------
def _look(switch, login, timeout):
    """(entries, {"ports", "vlans"}) of one switch. Raises when it can't be read."""
    vendor = switch["type"]
    conn = cc._connect(switch, login, timeout)
    try:
        _text, ents = cc.read_config(conn, vendor)
        outputs = {key: sw.run_first_working(conn, list(cmds), read_timeout=cc.CONFIG_TIMEOUT)[1]
                   for key, cmds in lldp.COMMANDS[vendor].items()}
        vlans = sw.run_first_working(conn, list(VLAN_COMMANDS[vendor]))[1]
    finally:
        cc._close(conn)
    return ents, {"ports": lldp.document(switch, outputs)["ports"],
                  "vlans": re.findall(r"(?m)^\s*(\d{1,4})\s+\S", vlans),
                  "heard": bool((outputs.get("lldp") or "").strip() or (outputs.get("cdp") or "").strip())}


def _why(exc):
    return str(exc) if isinstance(exc, ValueError) else sw.friendly_error(exc)


def read_source(switch, login, timeout, port, source):
    """Fill source from the switch. Returns '' or what's wrong."""
    name = switch.get("name") or switch["address"]
    try:
        ents, info = _look(switch, login, timeout)
    except Exception as exc:                                   # noqa: BLE001
        return f"Couldn't read the source switch, {name}: {_why(exc)}"
    hits = find_port(headers(ents), port)
    if len(hits) != 1:
        return f"{port} " + ("matches more than one port" if hits else "isn't in the config") + f" on the source switch, {name}."
    lines = lines_of(ents, hits[0])
    if any(_BUNDLE.match(t) for t in lines):
        return f"{port} on {name} is in a port-channel. Pick a port that isn't."
    if any(_ROUTED.match(t) for t in lines):
        return f"{port} on {name} is a routed port. Pick a switch port."
    if _nested(ents, hits[0]):
        return f"{port} on {name} has settings inside settings, which this can't copy."
    here = next((p for p in info["ports"] if port_id(p["port"]) == port_id(hits[0][len("interface "):])), {})
    source.update(address=switch["address"], header=hits[0], lines=lines, version=_version(ents), port=_short(hits[0]),
                  uplink=any(n["kind"] == "network" for n in here.get("neighbors", [])))
    return ""


def look_one(switch, login, timeout, source, source_type, typed, copy_description):
    """What copying would do on one switch. Never raises, never changes anything."""
    if switch["type"] != source_type:
        return cc._result(switch, "othertype", "It isn't the same type of switch as the source, so its ports are set up "
                                               "with other commands. It wasn't read.")
    try:
        ents, info = _look(switch, login, timeout)
    except Exception as exc:                                   # noqa: BLE001
        return cc._result(switch, "problem" if isinstance(exc, ValueError) else "unreachable", _why(exc))
    try:
        plan = build(source, switch["address"], ents, typed, info, copy_description)
    except Exception as exc:                                   # noqa: BLE001
        return cc._result(switch, "problem", f"The app couldn't work out its config: {exc}")
    todo = [i for i in plan["items"] if i["send"]]
    right = [i["port"] for i in plan["items"] if not i["send"]]
    notes = list(plan["notes"])
    if todo and not info["heard"]:
        notes.append("This switch didn't say what's plugged into its ports (no CDP or LLDP), so the app can't tell which "
                     "ones are uplinks. Check the list yourself.")
    if todo and source["uplink"]:
        notes.append("The source port goes to another switch. Make sure you want these ports set up like an uplink.")
    if todo and not wanted(source["lines"], copy_description, False)[0]:
        notes.append("The source port has no settings, so this clears these ports.")
    state = "ready" if todo else "nochange" if right else "skipped"
    detail = {"ready": f"{len(todo)} port{'' if len(todo) == 1 else 's'} would change.",
              "nochange": "These ports are already set up like that.", "skipped": "None of these ports can be changed."}[state]
    shown = [{"port": i["port"], "status": i["status"], "heard": i["heard"], "have": [mask_secrets(t) for t in i["have"]],
              "send": [mask_secrets(t) for t in i["send"]], "final": [mask_secrets(t) for t in i["final"]]} for i in todo]
    r = cc._result(switch, state, detail, notes=[mask_secrets(n) for n in notes], ports=shown, right=right,
                   skipped=plan["skipped"])
    r["_seen"], r["_info"] = reviewed(plan), info               # in memory only
    return r


def plan_copy(address, source, typed, info, copy_description, seen):
    """For change_one: the same work again on the config as it is now, sent only if it's still what was reviewed."""
    def plan(ents):
        now = build(source, address, ents, typed, info, copy_description)
        lines = to_send(now)
        if not lines:
            return {"state": "nochange", "detail": "The ports are already set up like that. Nothing was sent."}
        if reviewed(now) != seen:
            return {"state": "problem", "detail": "Its config changed since you looked. Look again. Nothing was sent."}
        items = [i for i in now["items"] if i["send"]]

        def check(after, gone):
            wrong = [i["port"] for i in items
                     if Counter(map(_norm, lines_of(after, i["header"]))) != Counter(map(_norm, i["final"]))]
            if wrong:
                return f"{', '.join(wrong)} didn't end up like the source."
            mine = {i["header"] for i in items}
            other = [e for e in gone if not e[0] or e[0][0] not in mine]
            return f"{len(other)} line{'' if len(other) == 1 else 's'} outside these ports went too." if other else ""
        return {"lines": lines, "check": check}
    return plan
