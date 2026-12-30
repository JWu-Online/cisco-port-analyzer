"""
Replace a switch: put an old switch's name, address, VLANs and port settings on a new Catalyst. The old one is a Catalyst (a 2960)
and the new one a 9300, or the old one is a Dell PowerConnect (dellread.py puts it in Cisco's words first) and the new one a 2960 or a 9300.

Only those are copied. The new switch ("the 9300" in the comments here) keeps its own logins, SNMP, access lists and everything else, and what the old switch has
besides them is listed, to do by hand. Two ways to get it on the 9300:

  * It's on the network, with a temporary address: the new config is the 9300's own one with the old switch's parts put in.
    It goes in the startup config the way Move a switch does it (configchange.prepare_one), so the 9300 only takes over
    the name and the address when it's plugged in at the old one's place.
  * A text file to paste over the console or load from USB (text_lines). It has no passwords in it, so it can be saved.

This file only works things out. A replacement is saved in data/replacements/<date-time>/ like a move (move.json, run.json),
and config.txt when it's the text file.
"""

import re
from datetime import datetime

import analyzer
import configchange as cc
import moveswitch as mv
import portcopy
from server.store import mask_secrets

SIZES = (8, 12, 16, 24, 48)                                    # how many ordinary ports a switch has; the ones after are uplinks
FULL = {"gi": "GigabitEthernet", "te": "TenGigabitEthernet", "tw": "TwoGigabitEthernet", "fi": "FiveGigabitEthernet",
        "twe": "TwentyFiveGigE", "fo": "FortyGigabitEthernet", "hu": "HundredGigE", "fa": "FastEthernet"}
SHORT = {v.lower(): k.capitalize() for k, v in FULL.items()}
# A 9300 the app can't read: what its ports are called. {port number up to: kind}
MODELS = {"gi": {48: "gi"}, "uxm": {36: "tw", 48: "te"}, "un": {48: "fi"}, "ux": {48: "te"}}
UPLINKS = {"te": 8, "gi": 4, "twe": 2, "fo": 2}
# The same for a 2960: a 2960-S or -X (Gi1/0/1, uplinks Gi1/0/49 or Te1/0/1), and an older one (Fa0/1, uplinks Gi0/1)
OLDER = ("2960x", "2960")
# Port settings of old Catalysts a 9300 doesn't have, besides portcopy._OLD_QOS
_GONE = re.compile(r"(?i)^(?:no\s+)?(?:switchport\s+trunk\s+encapsulation|energywise|media-type|power\s+rps|mvr)\b")
_SPEED = re.compile(r"(?i)^(?:no\s+)?(?:speed|duplex)\b")
_LEARNED = re.compile(r"(?i)^switchport\s+port-security\s+mac-address\s+sticky\s+[0-9a-f]{4}\.")
# Lines of the old switch nobody needs to do by hand
_BOILER = re.compile(r"(?i)^(?:version|boot-(?:start|end)-marker|boot|switch \d+ provision|hostname|crypto pki|vtp|vlan(?: internal| [\d,-]+$)|license|"
                     r"snmp-server location|no aaa new-model|ip default-gateway|ip route 0\.0\.0\.0 0\.0\.0\.0)\b")
_NOTHING = ("no ip address", "shutdown", "no ip route-cache")


# ---------------------------------------------------------------------------
# Ports
# ---------------------------------------------------------------------------
def port_parts(name):
    """'GigabitEthernet1/0/5' or 'Gi1/0/5' -> (kind, stack member, slot, number), or None for a management port."""
    m = re.fullmatch(r"(?i)([a-z]+?)\s*(\d+)/(?:(\d+)/)?(\d+)", name.strip())
    if not m or int(m.group(4)) == 0:
        return None
    kind, first, middle, last = m.group(1).lower(), int(m.group(2)), m.group(3), int(m.group(4))
    kind = SHORT.get(kind, kind).lower()
    return (kind, first, int(middle), last) if middle is not None else (kind, 1, first, last)


def short(header):
    """'interface TwentyFiveGigE1/1/1' -> 'Twe1/1/1'."""
    name = re.sub(r"(?i)^interface\s+", "", header).strip()
    m = re.match(r"([A-Za-z]+)(\d.*)$", name)
    return SHORT.get(m.group(1).lower(), m.group(1)) + m.group(2) if m else name


def full(name):
    """'te1/1/1' -> 'TenGigabitEthernet1/1/1', or '' when it isn't a 9300's port."""
    m = re.fullmatch(r"([A-Za-z]+)\s*(\d+/(?:[01]/)?\d+)", name.strip())
    if not m:
        return ""
    kind = m.group(1).lower()
    long = FULL.get(kind) or next((v for v in FULL.values() if v.lower() == kind), "")
    return long + m.group(2) if long and not m.group(2).endswith("/0") else ""


def _ports(text):
    return [h for h in portcopy.headers(cc.entries(text)) if port_parts(h[len("interface "):])]


def split(headers):
    """{header: is it an uplink?}. The ordinary ports are the kind each stack member has most of, up to 24 or 48."""
    groups, out = {}, {}
    for h in headers:
        kind, member, slot, number = port_parts(h[len("interface "):])
        groups.setdefault(member, []).append((h, kind, slot, number))
    for ports in groups.values():
        kinds = [p[1] for p in ports if p[2] == 0]
        most = max(set(kinds), key=kinds.count) if kinds else ""
        count = kinds.count(most)
        size = max([s for s in SIZES if s <= count] or [count])
        for h, kind, slot, number in ports:
            out[h] = slot != 0 or kind != most or number > size
    return out


def new_uplinks(headers):
    """Which of a new switch's ports are uplinks. On a 9300 they're in a module (Te1/1/1); a 2960's are ports like the others."""
    if any(port_parts(h[len("interface "):])[2] for h in headers):
        return {h for h in headers if port_parts(h[len("interface "):])[2]}
    return {h for h, up in split(headers).items() if up}


def guess_ports(target):
    """The ports of a new switch the app can't read, from what was picked on the page."""
    out, size = [], target["size"]
    if target["model"] == "2960":
        return [f"interface FastEthernet0/{n}" for n in range(1, size + 1)] + [f"interface GigabitEthernet0/{n}" for n in (1, 2)]
    if target["model"] == "2960x":
        for member in range(1, target["members"] + 1):
            up = ("TenGigabitEthernet", 1, 3) if target["uplinks"] == "te" else ("GigabitEthernet", size + 1, size + 5)
            out += [f"interface GigabitEthernet{member}/0/{n}" for n in range(1, size + 1)] + [f"interface {up[0]}{member}/0/{n}" for n in range(*up[1:])]
        return out
    for member in range(1, target["members"] + 1):
        for n in range(1, target["size"] + 1):
            kind = next(k for upto, k in MODELS[target["model"]].items() if n <= upto)
            out.append(f"interface {FULL[kind]}{member}/0/{n}")
        out += [f"interface {FULL[target['uplinks']]}{member}/1/{n}" for n in range(1, UPLINKS[target["uplinks"]] + 1)]
    return out


def clean_target(target, members=1):
    """What was picked for a 9300 the app can't read. Anything odd becomes the most common one."""
    target = target if isinstance(target, dict) else {}
    size = str(target.get("size") or "")
    return {"model": target.get("model") if target.get("model") in MODELS or target.get("model") in OLDER else "gi", "size": 24 if size == "24" else 48,
            "uplinks": target.get("uplinks") if target.get("uplinks") in UPLINKS else "te", "members": members}


def rows_for(old, new, target=None):
    """(rows for the page: each port of the old switch and the 9300 port it would go to, the 9300's ports)."""
    lines, olds = mv.config_lines(old["_text"]), _ports(old["_text"])
    uplink = split(olds)
    members = max([port_parts(h[len("interface "):])[1] for h in olds] or [1])
    news = _ports(new["_text"]) if new else guess_ports(clean_target(target, members))
    there = {portcopy.port_id(p["port"]) for p in (new or {}).get("ports", [])}
    state = {portcopy.port_id(p["port"]): p for p in old["ports"]}
    ordinary, fast, ups = {}, {}, new_uplinks(news)
    for h in news:
        kind, member, _slot, number = port_parts(h[len("interface "):])
        if h not in ups:
            ordinary[(member, number)] = h
        else:
            fast.setdefault(member, {}).setdefault(kind, []).append(h)
    pools = {}
    for member, kinds in fast.items():                         # a 9300's config lists the ports of every uplink module there is
        def rank(kind, kinds=kinds):
            seen = sum(portcopy.port_id(short(h)) in there for h in kinds[kind])
            return (seen == 0, ["te", "twe", "gi", "fo", "hu"].index(kind) if kind in ("te", "twe", "gi", "fo", "hu") else 9)
        pools[member] = list(kinds[min(kinds, key=rank)])
    rows = []
    for h in olds:
        name, body = short(h), mv._inside(lines, h)
        _kind, member, _slot, number = port_parts(h[len("interface "):])
        here = state.get(portcopy.port_id(name), {})
        rows.append({"old": name, "header": h, "uplink": uplink[h], "status": here.get("status", ""), "vlan": here.get("vlan", ""),
                     "heard": next((u["heard"] for u in old["uplinks"] if portcopy.port_id(u["port"]) == portcopy.port_id(name)), ""),
                     "description": mask_secrets(next((t.split(None, 1)[1] for t in body if re.match(r"(?i)description \S", t)), "")),
                     "settings": len(body), "new": "" if uplink[h] else short(ordinary.get((member, number), ""))})
    for r in sorted((r for r in rows if r["uplink"]), key=lambda r: not (r["heard"] or r["status"] == "connected")):   # used ones first
        pool = pools.get(port_parts(r["old"])[1], [])
        if pool:
            r["new"] = short(pool.pop(0))
    # Two uplinks in use keep their order: the lower port goes to the lower port
    for member in pools:
        mine = [r for r in rows if r["uplink"] and r["new"] and port_parts(r["old"])[1] == member and (r["heard"] or r["status"] == "connected")]
        for r, name in zip(mine, sorted((r["new"] for r in mine), key=analyzer.port_key)):
            r["new"] = name
    return rows, [short(h) for h in news]


def clean_map(asked, old, news):
    """{old header: new header} from the page's [{"old", "new"}], and what's wrong with it. news: the 9300's headers."""
    olds = {short(h).lower(): h for h in _ports(old["_text"])}
    known = {short(h).lower(): h for h in news}
    out, bad, taken = {}, [], {}
    for row in asked if isinstance(asked, list) else []:
        a, b = (str(row.get(k) or "").strip() for k in ("old", "new")) if isinstance(row, dict) else ("", "")
        h = olds.get(a.lower())
        if not h or not b:
            continue
        typed = full(b)
        target = known.get(b.lower()) or known.get(short("interface " + typed).lower() if typed else "")
        if not target:
            bad.append(f"{a}: {b[:30]!r} isn't a port on the new switch. Type one like Gi1/0/5 or Te1/1/1.")
        elif target in taken:
            bad.append(f"{a} and {taken[target]} both go to {short(target)}. Pick another port for one of them.")
        else:
            out[h], taken[target] = target, a
    if not out and not bad:
        bad.append("Match at least one port.")
    return out, bad


# ---------------------------------------------------------------------------
# The new config
# ---------------------------------------------------------------------------
def convert(body, to_uplink, drop_sticky):
    """(a port's lines for the 9300, [(why, line)] left out)."""
    keep, out = [], []
    for t in body:
        if portcopy._OLD_QOS.match(t) or _GONE.match(t):
            out.append(("old", t))
        elif to_uplink and _SPEED.match(t):
            out.append(("speed", t))
        elif drop_sticky and _LEARNED.match(t):
            out.append(("sticky", t))
        else:
            keep.append(re.sub(r"(?i)^(spanning-tree portfast) edge\b", r"\1", t))
    return keep, out


def _put(lines, header, body, before=None):
    """Make header's section have exactly these lines. A section that isn't there is added: before the first line that
    starts with `before`, else after the last interface."""
    secs = mv.sections(lines)
    at = next((i for i, (ln, _s, banner) in enumerate(secs) if not banner and ln.lower() == header.lower()), None)
    if at is None:
        starts = [i for i, (ln, _s, banner) in enumerate(secs) if not banner and ln.lower().startswith(before or "interface ")]
        at = starts[0] if before and starts else (starts[-1] + 1 if starts else len(lines) - 1)
        while not before and at < len(lines) and lines[at].startswith(" "):
            at += 1
        lines[at:at] = [header] + [" " + t for t in body] + ["!"]
        return
    end = at + 1
    while end < len(lines) and lines[end].startswith(" "):
        end += 1
    lines[at + 1:end] = [" " + t for t in body]


def _where(ports):
    names = [short(p) for p in ports]
    return ", ".join(names[:6]) + (f" and {len(names) - 6} more" if len(names) > 6 else "")


def _missing(needs, new, made):
    """What the ports name that the 9300 doesn't have, or (when it can't be read) what to check."""
    ents = cc.entries(new["_text"]) if new else []
    used = {}
    for header, body in needs:
        for t in body:
            for pattern, kind in ((r"(?i)^service-policy\s+(?:input|output)\s+(\S+)$", "policy"), (r"(?i)^(?:ip|ipv6|mac)\s+access-group\s+(\S+)", "access list"),
                                  (r"(?i)^source\s+template\s+(\S+)", "template"), (r"(?i)^network-policy\s+(\d+)$", "network-policy profile")):
                m = re.match(pattern, t)
                if m:
                    used.setdefault((kind, m.group(1)), []).append((header, t))
            if re.match(r"(?i)^(?:dot1x|authentication|mab)\b", t):
                used.setdefault(("802.1X", ""), []).append((header, t))
    top = [" ".join(t.lower().split()).split() for p, t in ents if not p]
    starts = {"policy": ("policy-map",), "access list": ("ip", "ipv6", "mac", "access-list"), "template": ("template",), "network-policy profile": ("network-policy",)}
    out = []
    for (kind, name), where in used.items():
        if kind == "802.1X":
            has = "dot1x system-auth-control".split() in top
        else:
            has = any(w[0] in starts[kind] and name.lower() in w[1:] for w in top)
        if not has:
            what = "802.1X (dot1x system-auth-control and its RADIUS servers)" if kind == "802.1X" else f"the {kind} {name}"
            out.append((what, [w[0] for w in where], where))
    return out


def build(old, new, form, ports, drop_sticky=True, target=None):
    """form: moveswitch.clean_form()'s. ports: clean_map()'s. new: the 9300's facts, or None for a text file (then target is what was picked
    on the page, or the facts of the switch the file is for).
    {"stops", "warnings", "lines" (the 9300's whole startup config, passwords and all: memory only; [] without a 9300), "text" (the
    lines to paste, no passwords), "removed", "added", "manual", "ports", "uplink", "vlan_ids"}."""
    stops, warn, manual = [], [], []
    done = {"stops": stops, "warnings": warn, "lines": [], "text": [], "removed": [], "added": [], "manual": manual, "ports": [], "uplink": "", "vlan_ids": []}
    was = mv.config_lines(old["_text"])
    here = old["management"]
    on = re.match(r"(?i)^vlan\s*(\d+)$", here["where"]) if here else None
    if not on:
        stops.append("The app couldn't tell which address is the old switch's own." if not here else
                     f"The old switch's address is on {here['where']}, not on a VLAN, so the app can't copy it.")
        return done
    vlan, svi = int(on.group(1)), f"interface Vlan{on.group(1)}"
    dell, like = old.get("vendor") == "dell", new or (target if "_text" in (target or {}) else None)
    c9 = like["model"].upper().startswith("C9") if like else clean_target(target)["model"] not in OLDER
    ups = new_uplinks(_ports(like["_text"]) if like else guess_ports(clean_target(target, 9)))

    def by_hand(what, found, todo, text=""):
        manual.append({"what": what, "lines": [{"section": mask_secrets(s), "line": mask_secrets(ln)} for ln, s in found], "todo": todo, "text": text})
        if text:
            warn.append(text)

    # ---- the ports, and the port-channels they're in ----
    left, bodies, states = {}, [], {portcopy.port_id(p["port"]): p for p in old["ports"]}
    ents = cc.entries("\n".join(was))
    for h in _ports(old["_text"]):
        body = mv._inside(was, h)
        if h not in ports:
            if body and [t.lower() for t in body] != ["shutdown"]:
                left[h] = body
            continue
        got, out = convert(body, ports[h] in ups, drop_sticky)
        if portcopy._nested(ents, h):
            left[h] = body
        bodies.append((ports[h], got))
        for why, t in out:
            left.setdefault(why, {}).setdefault(t, []).append(ports[h])
        port = states.get(portcopy.port_id(short(h)), {})
        done["ports"].append({"old": short(h), "new": short(ports[h]), "status": port.get("status", ""), "vlan": port.get("vlan", ""),
                              "description": mask_secrets(next((t.split(None, 1)[1] for t in body if re.match(r"(?i)description \S", t)), ""))})
    groups = sorted({int(m.group(1)) for _h, body in bodies for m in (re.match(r"(?i)^channel-group (\d+)", t) for t in body) if m})
    channels = [(f"interface Port-channel{n}", convert(mv._inside(was, f"interface Port-channel{n}"), False, drop_sticky)[0]) for n in groups]
    secret = [(t, h) for h, body in bodies + channels for t in body if mask_secrets(t) != t]
    if secret:
        by_hand("Port lines with a password in them", secret, "Not copied. Type them with the real password.",
                f"{len(secret)} port line{' has' if len(secret) == 1 else 's have'} a password in, so the app leaves {'it' if len(secret) == 1 else 'them'} out.")
        bodies, channels = ([(h, [t for t in body if mask_secrets(t) == t]) for h, body in side] for side in (bodies, channels))

    # ---- the VLANs and the address ----
    vlans = [v for v in old["vlans"] if v["id"] != 1]
    named = [(f"vlan {v['id']}", [] if v["name"] == f"VLAN{v['id']:04d}" else [f"name {v['name']}"]) for v in vlans]
    done["vlan_ids"] = sorted({v["id"] for v in vlans} | {1})
    mine = mv._inside(was, svi)
    more = [t for t in mine if re.match(r"(?i)^ip address ", t)][1:]
    address = [t for t in mine if not re.match(r"(?i)^(?:no )?ip address\b|^shutdown$|^no ip route-cache", t)] + [f"ip address {form['ip']} {form['mask']}"]
    ways = [f"ip default-gateway {form['gateway']}", f"ip route 0.0.0.0 0.0.0.0 {form['gateway']}"]      # one works with ip routing, the other without
    if not c9:                                                 # a 2960 may not know "ip route" at all
        ways = ways[1:] if new and any(not p and t.lower() == "ip routing" for p, t in cc.entries(new["_text"])) else ways[:1]
    place = [f"snmp-server location {form['location']}"] if form["location"] else []

    text = [f"hostname {form['hostname']}"]
    for header, body in named + channels + bodies:
        text += [header] + [" " + t for t in body] + ["!"]
    text += [svi] + [" " + t for t in address] + [" no shutdown", "!"] + ways + place + ["end"]
    done["text"] = text

    # ---- the 9300's own config with those in it ----
    made = set(done["vlan_ids"])
    if new:
        lines, temp = mv.config_lines(new["_text"]), new["management"]
        if not temp:
            stops.append("The app couldn't tell which address is the new switch's own. Give it a typed-in address (not DHCP), the one on your switch list, and read it again.")
        lines = [ln for ln, _s, banner in mv.sections(lines) if banner or not (mv._DEFAULT_ROUTE.match(ln) or re.match(r"(?i)^snmp-server location\b", ln))]
        at = next((i for i, (ln, _s, banner) in enumerate(mv.sections(lines)) if not banner and ln.lower().startswith("hostname ")), None)
        if at is None:
            stops.append("The new switch's config has no name (hostname) in it. Give it one and read it again.")
        else:
            lines[at] = f"hostname {form['hostname']}"
        for header, body in named:
            _put(lines, header, body, before="interface ")
        for header, body in channels:
            _put(lines, header, body, before="interface ")
        for header, body in bodies:
            _put(lines, header, body)
        if temp and temp["where"].lower() != svi[len("interface "):].lower():
            if re.match(r"(?i)^vlan\s*\d+$", temp["where"]):
                _put(lines, f"interface {temp['where']}", ["no ip address", "shutdown"])
                still = [s for s in ((ln.strip(), sec) for ln, sec, b in mv.sections(lines) if not b)
                         if re.search(rf"(?i)\b{re.escape(temp['where'])}$", s[0]) and not s[0].lower().startswith("interface ")]
                if still:
                    by_hand("The new switch's own lines that use its temporary VLAN", still, f"After the swap, change {temp['where']} to Vlan{vlan} in them.",
                            f"The new switch has lines that use {temp['where']}, which loses its address: " + "; ".join(mask_secrets(s[0]) for s in still[:4]) + ".")
            else:
                warn.append(f"The new switch keeps its temporary address {temp['ip']} on {temp['where']}. Take it off if you don't need it.")
        _put(lines, svi, address)
        end = len(lines) - 1
        lines[end:end] = ways + place
        done["lines"] = lines
        made |= mv.vlan_ids(lines)
        stops += mv.blockers(new, lines)
        gone, came = cc.compare(cc.entries(new["_text"]), cc.entries("\n".join(lines)))
        done["removed"], done["added"] = cc._shown(gone), cc._shown(came)
        if not c9 and not (dell and re.match(r"(?i)^WS-C2960", new["model"])):
            stops.append(f"The new switch is a {new['model'] or 'model the app does not know'}, not a Catalyst {'2960 or ' if dell else ''}9300. Did you pick the right one?")
        others = [a for a in new["addresses"] if a != temp and a["where"].lower() != svi[len("interface "):].lower()]
        if others:
            warn.append("The new switch keeps its other addresses: " + ", ".join(f"{a['ip']} on {a['where']}" for a in others) + ". Take them off if it was used somewhere else before.")
        busy = [p["port"] for p in new["ports"] if p["status"] == "connected"]
        if len(busy) > 4:
            stops.append(f"{len(busy)} ports are in use on the new switch, so it doesn't look like an empty switch. This would replace its port settings.")
        if re.search(r"(?i)-\d+(?:S|T[A-Z]*)\b", new["model"]) and re.search(r"(?i)-\d+\w*P|\b\d{4}P\b", old["model"]):
            warn.append(f"The {new['model']} gives no power over its ports (PoE), and the old {old['model']} does. Phones and access points won't turn on.")
    elif not c9 and not dell:
        stops.append("From an old Catalyst the app only goes to a 9300. Pick a 9300 as the new switch.")
    odd = next((ln for ln in text if re.search(r"[^\x20-\x7e]", ln)), None)
    if odd:
        stops.append(f"This line has a character that can't be copied safely: {mask_secrets(odd)[:80]}")

    # ---- the uplink ----
    up = next((h for h in ports if short(h).lower() == form["uplink"].lower()), None)
    if not up:
        stops.append("Pick the port that's the uplink, and match it to a port on the new switch.")
    else:
        done["uplink"] = short(ports[up])
        conf = dict(bodies)[ports[up]]
        for name, lines_ in [(f"uplink {done['uplink']}", conf)] + [(h[len("interface "):], b) for h, b in channels
                                                                   if any(re.match(rf"(?i)^channel-group {h.split('channel')[-1]}\b", t) for t in conf)]:
            why = mv._carries(lines_, vlan)
            if why:
                (warn if "depends" in why else stops).append(f"The {name} {why}.")
        if new and any(re.match(r"(?i)^ip dhcp snooping$", ln) for ln in done["lines"]) and "ip dhcp snooping trust" not in [t.lower() for t in conf]:
            warn.append(f"DHCP snooping is on on the new switch, and the uplink {done['uplink']} isn't trusted, so devices may not get addresses.")
        warn.append(f"The uplink goes in {done['uplink']}. Check that the 9300 has the module and the SFP for it, and that they fit the other end." if c9 else
                    f"The uplink goes in {done['uplink']}. Check that the SFP fits the 2960 and the other end. On a 2960 with 10 Gb uplinks, Te1/0/1 and Gi1/0/49 are the same hole: "
                    "it's Te with a 10 Gb SFP+ and Gi with a 1 Gb SFP. Match the one yours will be.")
    if vlan not in made:
        stops.append(f"The management VLAN {vlan} isn't on the old switch's VLAN list. Read it again.")
    lost = sorted({int(t.split()[-1]) for _h, body in bodies for t in body if re.match(r"(?i)^switchport (?:access|voice) vlan \d+$", t)} - made)
    if lost:
        warn.append(f"Ports use VLAN {mv._ranges(lost)}, which isn't on the old switch. Those ports won't work until it's made.")

    # ---- what's left to do by hand ----
    for what, found, todo, said in old.get("_manual", []):
        by_hand(what, found, todo, said)
    whole = [(h, body) for h, body in left.items() if h.startswith("interface ") and h not in ports]
    if whole:
        by_hand("Ports not copied", [(t, short(h)) for h, body in whole for t in body], "They have no port on the new switch. Move what's plugged into them, or set up another port.",
                f"{len(whole)} port{'' if len(whole) == 1 else 's'} of the old switch {'has' if len(whole) == 1 else 'have'} settings but no port on the new switch: {_where([h for h, _b in whole])}.")
    nested = [h for h in left if h.startswith("interface ") and h in ports]
    if nested:
        by_hand("Ports with settings inside settings", [(t, short(h)) for h in nested for t in left[h]], "Check these ports: only the outer lines were copied.",
                f"Check {_where(nested)}: they have settings inside settings, which aren't copied.")
    for why, what, todo in (("old", "Old settings the new switch doesn't have", "Trunk encapsulation: nothing to do. QoS (mls, srr-queue, auto qos): set it up the new switch's way if you use it."),
                            ("speed", "Speed and duplex on the uplinks", "Left out, because the new uplink ports work at another speed. Set them again only if the uplink doesn't come up."),
                            ("sticky", "Port security's learned addresses, left out", "The new switch learns them again, so it doesn't matter if two cables get swapped.")):
        if why in left:
            by_hand(what, [(t, _where(where)) for t, where in left[why].items()], todo)
    odd_speed = [(t, short(h)) for h, body in bodies for t in body if re.match(r"(?i)^(?:speed 10$|duplex half)", t)]
    if odd_speed:
        by_hand("Ports fixed at 10 Mb or half duplex", odd_speed, "Copied, but some models can't do it. Check that these ports come up.")
    for what, where, found in _missing(bodies + channels, new, made):
        by_hand(f"Needed by ports: {what}", [(t, short(h)) for h, t in found[:12]], "Create it on the new switch and read it again before you prepare it, or do it after the swap." if new else "Make sure the new switch has it.",
                f"Ports use {what}, " + ("which isn't on the new switch: " if new else "so the new switch has to have it: ") + _where(where) + ".")
    if more:
        by_hand("The old switch's extra addresses", [(t, svi) for t in more], "Type them on the new switch if they're still needed.")
    if form["hostname"] != (new or {}).get("hostname"):
        by_hand("SSH keys", [], "They're never copied. If SSH doesn't connect after the swap, type this on the console: crypto key generate rsa modulus 2048")
    moved = {h.lower() for h in _ports(old["_text"])} | {svi.lower()} | {h.lower() for h, _b in channels}
    empty = set()
    for p, t in ents:
        if not p and t.lower().startswith("interface ") and all(x.lower() in _NOTHING for x in mv._inside(was, t)):
            empty.add(t.lower())
    theirs = {(p, " ".join(t.split())) for p, t in cc.entries("\n".join(done["lines"]))}
    rest = []
    for p, t in ents:
        top = p[0] if p else t
        if top.lower() in moved | empty or _BOILER.match(top) or (p, " ".join(t.split())) in theirs:
            continue
        rest.append((t, " > ".join(p)))
    if rest:
        by_hand("Other settings of the old switch, not copied", rest, "The new switch doesn't have these lines. Most are done another way in your standard setup, so only add what's missing, before you prepare the new switch or after the swap."
                if new else "Check that the new switch's standard setup covers these.")
    return done


# ---------------------------------------------------------------------------
# Saved replacements
# ---------------------------------------------------------------------------
def save(out_dir, old_row, old, new_row, new, form, plan, who, status, protocol="", target=None):
    """Kept like a move, so Still ready?, Undo and the check work the same. status: "prepared", "unsure" or "text"."""
    row = new_row or dict(old_row, type="cisco_ios", protocol=protocol or old_row["protocol"])
    is_text = status == "text"
    more = {"kind": "replace", "status": status, "text": is_text, "ports": plan["ports"], "uplink": plan["uplink"], "vlan_ids": plan["vlan_ids"],
            "replaces": {"address": old_row["address"], "name": old["hostname"] or old_row.get("name") or old_row["address"], "model": old["model"], "ip": old["management"]["ip"]},
            "model": (new or {}).get("model") or _model(target)}
    lines = plan["text"] if is_text else plan["lines"]
    folder = mv.save_move(out_dir, row, new or old, form, dict(plan, lines=lines, changes=[]), who, more=more)
    if is_text:
        (folder / "config.txt").write_bytes("\r\n".join(file_lines(old, form, plan, target)).encode("ascii"))
    return folder


def _model(target):
    if "_text" in (target or {}):
        return f"Catalyst {target['model']}"
    return "Catalyst 2960" if clean_target(target)["model"] in OLDER else "Catalyst 9300"


def file_lines(old, form, plan, target=None):
    """The text file: what to paste, with how to use it on top."""
    clean = re.sub(r"[^\x20-\x7e]", "", f"{old['hostname'] or old['address']} ({old['model'] or 'old switch'})")
    return [f"! {clean} -> {form['hostname']} on a {_model(target)}, made {datetime.now():%Y-%m-%d %H:%M} by Switch Multitool",
            "! Unplug the old switch from the network first if the address is the same.",
            "! From USB:     copy usbflash0:config.txt running-config",
            "! By console:   type \"configure terminal\", then paste everything below",
            "! Look it over, then save it with:  write memory", "!"] + plan["text"] + [""]
