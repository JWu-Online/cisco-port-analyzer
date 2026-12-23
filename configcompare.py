"""Config change's Compare tool: is each ticked switch running the same config as a reference switch, and if not,
what's different? It logs in and runs show running-config, and never changes anything.

The differences come in three groups, so the ones that matter aren't buried, and nothing is hidden:
    settings   everything that isn't in the two below: VLANs, access lists, SNMP, logins, uplink bundles...
    ports      the config of the physical ports (they nearly always differ), ports with the same difference together
    expected   what is different on any two switches: name, own address, location, certificates, and passwords the
               switch stores scrambled (the same password is scrambled differently on each switch)
A switch is "same" when settings and ports have no difference.
"""

import re
from collections import Counter

import analyzer
import configchange as cc
import switches as sw
from server.store import REMOVED, mask_secrets

_EXPECTED = re.compile(r"(?i)^(?:hostname|switchname|snmp-server\s+(?:location|engineid)|syslocation|crypto\s+pki|"
                       r"switch\s+\d+\s+provision|ip\s+address|ipv6\s+address)\b")
_OWN_ADDRESS = re.compile(r"(?i)^(?:ip|ipv6)\s+address\b")
_NOT_A_PORT = re.compile(r"(?i)^interface\s+(?:vlan|loopback|mgmt|tunnel|null|nve|port-channel|out-of-band)")
# A secret the switch keeps scrambled with a random salt (or its own ID): two copies of one password look different
_SCRAMBLED = re.compile(r"(?i)\s[4-9]\s+\S{6,}|\b0x[0-9a-f]{8,}|\bencrypted\b|\b[0-9a-f]{24,}\b")


def within(ents, section):
    """Only what's in this section (and its header line). Everything when no section is given."""
    if not section:
        return ents
    return [(p, t) for p, t in ents if any(cc._same_section(section, h) for h in p + (t,))]


def _clean(ents):
    """Spaces evened out, and access list lines without their numbers (their order is compared on its own)."""
    out = []
    for path, text in ents:
        text = " ".join(text.split())
        if path and cc._ACL_HEADER.match(path[-1]):
            text = re.sub(r"^\d+\s+(?=(?:permit|deny|remark)\b)", "", text)
        out.append((path, text))
    return out


def _port_of(entry):
    """The physical port this entry belongs to, or None."""
    for text in entry[0] + (entry[1],):
        if text.lower().startswith("interface "):
            return None if _NOT_A_PORT.match(text) else text
    return None


def _expected(entry):
    path, text = entry
    top = path[0] if path else text
    if path and not top.lower().startswith("crypto pki"):
        return bool(top.lower().startswith("interface ") and _OWN_ADDRESS.match(text))
    return bool(_EXPECTED.match(top))


def _masked(entry):
    return tuple(mask_secrets(p) for p in entry[0]), mask_secrets(entry[1])


def _acl_lines(ents):
    lists = {}
    for path, text in ents:
        if path and cc._ACL_HEADER.match(path[-1]):
            lists.setdefault(path[-1], []).append(text)
        elif not path:
            m = re.match(r"(?i)^(access-list\s+\d+)\s+(.+)$", text)
            if m:
                lists.setdefault(m.group(1), []).append(m.group(2))
    return lists


def _order(ref, ents):
    """Access lists whose shared lines are in another order. A switch uses the first line that matches, so that counts."""
    mine, theirs = _acl_lines(ents), _acl_lines(ref)
    out = []
    for name, want in theirs.items():
        have = mine.get(name, [])
        both = set(want) & set(have)
        if [t for t in want if t in both] != [t for t in have if t in both]:
            out.append(name)
    return out


def _ports(missing, extra):
    """[{"ports", "kind": "lines"|"missing"|"extra", "missing", "extra"}], ports with the same difference together."""
    by_port = {}
    for side, ents in (("missing", missing), ("extra", extra)):
        for e in ents:
            d = by_port.setdefault(_port_of(e), {"missing": [], "extra": [], "kind": "lines"})
            if not e[0]:
                d["kind"] = side                             # the port itself is only on one of the two switches
            else:
                d[side].append(mask_secrets(e[1]))
    groups = {}
    for port, d in by_port.items():
        lines = ((), ()) if d["kind"] != "lines" else (tuple(d["missing"]), tuple(d["extra"]))
        groups.setdefault((d["kind"],) + lines, []).append(analyzer.short_port(port[len("interface "):].strip()))
    return [{"ports": sorted(names, key=analyzer.port_key), "kind": k, "missing": list(m), "extra": list(x)}
            for (k, m, x), names in groups.items()]


def differences(ref, ents):
    """What's different between two configs (entries). Everything returned has its secrets masked."""
    ref, ents = _clean(ref), _clean(ents)
    missing, extra = cc.compare(ref, ents)
    order = _order(ref, ents)
    out = {"settings": {"missing": [], "extra": []}, "expected": {"missing": [], "extra": []}, "order": order}
    left = Counter(_masked(e) for e in extra)
    twins = Counter()                                        # the same line on both, except for the secret in it
    scrambled = Counter()
    for e in missing:
        m = _masked(e)
        if REMOVED in m[1] and left[m] > 0:
            left[m] -= 1
            twins[m] += 1
            scrambled[m] += 1 if _SCRAMBLED.search(e[1]) else 0
    ports = {"missing": [], "extra": []}
    for side, side_ents in (("missing", missing), ("extra", extra)):
        pairs, hidden = Counter(twins), Counter(scrambled)
        for e in side_ents:
            m, note, group = _masked(e), "", "settings"
            if pairs[m] > 0:
                pairs[m] -= 1
                note = " (not the same one)"
                if hidden[m] > 0:
                    hidden[m] -= 1
                    note, group = " (scrambled, so the app can't tell if it's the same)", "expected"
            if group == "settings" and _expected(e):
                group = "expected"
            if group == "settings" and _port_of(e):
                ports[side].append(e)
                continue
            out[group][side].append({"section": " > ".join(m[0]), "line": m[1] + note})
    out["ports"] = _ports(ports["missing"], ports["extra"])
    return out


def _n(count, one, many=""):
    return f"{count} {one if count == 1 else many or one + 's'}"


def summary(diff):
    """(state, one sentence)."""
    parts = []
    s = diff["settings"]
    if s["missing"]:
        parts.append(f"{_n(len(s['missing']), 'line')} missing")
    if s["extra"]:
        parts.append(f"{_n(len(s['extra']), 'extra line')}")
    if diff["order"]:
        parts.append(f"{_n(len(diff['order']), 'access list')} in another order")
    ports = sum(len(p["ports"]) for p in diff["ports"])
    if ports:
        parts.append(f"{_n(ports, 'port')} set up differently")
    if parts:
        only = "Only the ports differ: " if ports and len(parts) == 1 else ""
        return "differs", only + ", ".join(parts) + "."
    if diff["expected"]["missing"] or diff["expected"]["extra"]:
        return "same", "Only what's different on every switch (its name, address, stored passwords...)."
    return "same", ""


def read_reference(switch, login, timeout, section, ref):
    """Read the reference's config into ref["ents"]. Returns '' or what went wrong."""
    name = switch.get("name") or switch["address"]
    try:
        conn = cc._connect(switch, login, timeout)
        try:
            _text, ents = cc.read_config(conn, switch["type"])
        finally:
            cc._close(conn)
    except Exception as exc:                                   # noqa: BLE001
        why = str(exc) if isinstance(exc, ValueError) else sw.friendly_error(exc)
        return f"Couldn't read the reference switch, {name}: {why}"
    ref["ents"] = within(ents, section)
    if not ref["ents"]:
        return f"The reference switch, {name}, has no section \"{mask_secrets(section)}\"."
    return ""


def compare_one(switch, login, timeout, section, reference, ref):
    """Compare one switch with the reference. Never raises, never changes anything."""
    if switch["type"] != reference["type"]:
        return cc._result(switch, "othertype", f"It's a {sw.TYPES[switch['type']]} and the reference is a "
                          f"{sw.TYPES[reference['type']]}. They type their configs differently, so it wasn't read.")
    try:
        conn = cc._connect(switch, login, timeout)
    except Exception as exc:                                   # noqa: BLE001
        return cc._result(switch, "unreachable", sw.friendly_error(exc))
    try:
        _text, ents = cc.read_config(conn, switch["type"])
    except Exception as exc:                                   # noqa: BLE001
        return cc._result(switch, "problem", str(exc) if isinstance(exc, ValueError) else sw.friendly_error(exc))
    finally:
        cc._close(conn)
    diff = differences(ref["ents"], within(ents, section))
    state, detail = summary(diff)
    return cc._result(switch, state, detail, diff=diff)
