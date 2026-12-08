"""
topology.py - Switch stack topology view for the Cisco Port Analyzer.

Draws every member of a Cisco switch stack as a front panel with ports 1-48,
showing the VLAN on each port and whether the port was active within the last
N months (default 6). The result is a single self-contained HTML page.

How "active" is decided (see README for the long version):
  1. Link is up right now                          -> active
  2. 'show interfaces link' says the link went down
     less than N months ago (and not just at boot)  -> active
  3. 'Last input' / 'Last output' less than N months -> active
  4. This tool saw the port up on an earlier run    -> active (history file)
  If none of those, the port is "inactive" only when we have N months of
  evidence (switch uptime and/or earlier runs). Otherwise it is "unknown".

Usage:
    python topology.py <host> [<host> ...] -u <username> [-p telnet|ssh] [-m 6]
    python topology.py --demo
"""
import argparse
import getpass
import json
import os
import re
import sys
import webbrowser
from datetime import datetime, timedelta
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from analyzer import parse_interfaces  # reuse the existing 'show interfaces' parser

BASE_DIR = Path(__file__).resolve().parent
HISTORY_DIR = BASE_DIR / "history"
OUTPUT_DIR = BASE_DIR / "output"
TEMPLATE_DIR = BASE_DIR / "templates"

DAYS_PER_MONTH = 30.44
FIRST_PORT, LAST_PORT = 1, 48          # only front-panel ports 1-48 are drawn
EXCLUDED_TYPES = {"Ap"}                 # AppGigabitEthernet (internal app port on Cat9k)

COMMANDS = {
    "switch": "show switch",
    "neighbors": "show switch neighbors",
    "stack_ports": "show switch stack-ports",
    "version": "show version",
    "status": "show interfaces status",
    "link": "show interfaces link",
    "interfaces": "show interfaces",
}

INVALID_RE = re.compile(r"% ?(Invalid input|Incomplete command|Ambiguous command)", re.I)


# --------------------------------------------------------------------------
# Interface names
# --------------------------------------------------------------------------

_TYPE_SHORT = {
    "gigabitethernet": "Gi", "gi": "Gi",
    "fastethernet": "Fa", "fa": "Fa",
    "tengigabitethernet": "Te", "te": "Te",
    "twogigabitethernet": "Tw", "tw": "Tw",
    "fivegigabitethernet": "Fi", "fi": "Fi",
    "twentyfivegige": "Twe", "twentyfivegigabitethernet": "Twe", "twe": "Twe",
    "fortygigabitethernet": "Fo", "fo": "Fo",
    "hundredgige": "Hu", "hundredgigabitethernet": "Hu", "hu": "Hu",
    "appgigabitethernet": "Ap", "ap": "Ap",
    "ethernet": "Et", "et": "Et",
}

_NAME_RE = re.compile(r"^([A-Za-z-]+)\s*(\d+(?:/\d+){1,2})$")


def normalize_intf(name):
    """'GigabitEthernet1/0/5' and 'Gi1/0/5' both become 'Gi1/0/5'."""
    m = _NAME_RE.match(name.strip())
    if not m:
        return name.strip()
    prefix, nums = m.groups()
    short = _TYPE_SHORT.get(prefix.lower(), prefix[:2].capitalize())
    return f"{short}{nums}"


def port_position(short_name):
    """Return (type, member, slot, port) for a short interface name, or None.

    Gi2/0/14 -> ('Gi', 2, 0, 14)   stack member 2, front panel, port 14
    Fa0/7    -> ('Fa', 1, 0, 7)    standalone switch, treated as member 1
    """
    m = _NAME_RE.match(short_name)
    if not m:
        return None
    prefix, nums = m.groups()
    parts = [int(n) for n in nums.split("/")]
    if len(parts) == 3:
        member, slot, port = parts
    else:
        member, (slot, port) = 1, parts
    return prefix, member, slot, port


# --------------------------------------------------------------------------
# Durations (Cisco prints "00:12:44", "3d04h", "26w3d", "1y2w", "never")
# --------------------------------------------------------------------------

_UNIT = {"y": timedelta(days=365), "w": timedelta(weeks=1), "d": timedelta(days=1),
         "h": timedelta(hours=1), "m": timedelta(minutes=1)}
_DURATION_TOKEN = re.compile(r"^(\d+:\d{2}:\d{2}|(?:\d+[ywdhm])+)$")


def parse_cisco_duration(text):
    """Return (timedelta, granularity) or (None, None).

    Granularity is the size of the smallest unit shown. "26w3d" really means
    "somewhere between 26w3d and 26w4d", so the granularity is one day. We need
    it to tell "down since the switch booted" apart from "went down later".
    """
    if not text:
        return None, None
    text = text.strip()
    if not _DURATION_TOKEN.match(text):
        return None, None
    if ":" in text:
        h, m, s = (int(x) for x in text.split(":"))
        return timedelta(hours=h, minutes=m, seconds=s), timedelta(seconds=1)
    total, smallest = timedelta(), None
    for num, unit in re.findall(r"(\d+)([ywdhm])", text):
        total += int(num) * _UNIT[unit]
        smallest = _UNIT[unit]
    return total, smallest


def parse_uptime_words(text):
    """'1 year, 23 weeks, 2 days, 3 hours, 5 minutes' -> timedelta."""
    if not text:
        return None
    units = {"year": timedelta(days=365), "week": timedelta(weeks=1), "day": timedelta(days=1),
             "hour": timedelta(hours=1), "minute": timedelta(minutes=1)}
    total, found = timedelta(), False
    for num, unit in re.findall(r"(\d+)\s+(year|week|day|hour|minute)s?", text):
        total += int(num) * units[unit]
        found = True
    return total if found else None


def human_span(td):
    """Short, friendly length of time: '3 weeks', '5 months', '1 year 2 months'."""
    days = td.total_seconds() / 86400
    if days < 1:
        return f"{max(1, int(td.total_seconds() // 3600))} hours"
    if days < 14:
        return f"{int(days)} days"
    if days < 60:
        return f"{int(days // 7)} weeks"
    months = int(days // DAYS_PER_MONTH)
    if months < 12:
        return f"{months} months"
    years, months = divmod(months, 12)
    return f"{years} year{'s' if years > 1 else ''}" + (f" {months} months" if months else "")


# --------------------------------------------------------------------------
# Parsers - one per command
# --------------------------------------------------------------------------

_SWITCH_ROW = re.compile(
    r"^\s*(\*)?\s*(\d+)\s+(Active|Standby|Member|Master)\s+"
    r"([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+(\d+)\s+(\S+)\s+(.+?)\s*$")


def parse_show_switch(output):
    """'show switch' -> {member: {role, mac, priority, state}}."""
    members = {}
    for line in output.splitlines():
        m = _SWITCH_ROW.match(line)
        if m:
            role = m.group(3)
            members[int(m.group(2))] = {
                "role": "Active" if role == "Master" else role,
                "mac": m.group(4),
                "priority": int(m.group(5)),
                "state": m.group(7).strip(),
            }
    return members


def parse_two_port_table(output):
    """'show switch neighbors' / 'show switch stack-ports' -> {member: (port1, port2)}."""
    rows = {}
    for line in output.splitlines():
        m = re.match(r"^\s*(\d+)\s+(\S+)\s+(\S+)\s*$", line)
        if m:
            rows[int(m.group(1))] = (m.group(2), m.group(3))
    return rows


def parse_version(output):
    """'show version' -> hostname, stack uptime, and per-member model/uptime."""
    info = {"hostname": "", "uptime": None, "uptime_text": "", "members": {}}
    m = re.search(r"^(\S+) uptime is (.+?)\s*$", output, re.M)
    if m:
        info["hostname"] = m.group(1)
        info["uptime_text"] = m.group(2)
        info["uptime"] = parse_uptime_words(m.group(2))

    # The table near the bottom:  "*    1 56    C9300-48P   17.06.05   CAT9K_IOSXE   INSTALL"
    in_table = False
    for line in output.splitlines():
        if re.match(r"^\s*Switch\s+Ports\s+Model", line):
            in_table = True
            continue
        if in_table:
            row = re.match(r"^\s*\*?\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)", line)
            if row:
                info["members"].setdefault(int(row.group(1)), {})["model"] = row.group(3)
            elif not line.strip() and info["members"]:
                in_table = False

    # Blocks for the other members:  "Switch 02" / "---------" / "Switch uptime : 3 weeks..."
    blocks = re.split(r"^Switch 0*(\d+)\s*\n\s*-{4,}\s*$", output, flags=re.M)
    for i in range(1, len(blocks) - 1, 2):
        num, body = int(blocks[i]), blocks[i + 1]
        entry = info["members"].setdefault(num, {})
        up = re.search(r"Switch [Uu]ptime\s*:\s*(.+)", body)
        if up:
            entry["uptime_text"] = up.group(1).strip()
            entry["uptime"] = parse_uptime_words(up.group(1))
        model = re.search(r"Model [Nn]umber\s*:\s*(\S+)", body)
        if model:
            entry.setdefault("model", model.group(1))
    return info


_STATUS_WORDS = {
    "connected", "notconnect", "disabled", "err-disabled", "err-disable", "inactive",
    "suspended", "xcvr-inval", "monitoring", "faulty", "sfpAbsent", "notpresent", "down",
}


def parse_status(output):
    """'show interfaces status' -> {short_name: {desc, status, vlan, duplex, speed, type}}.

    The description column can contain spaces, so (like analyzer.py) we find the
    status word by scanning from the right, then read the columns after it.
    """
    ports = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 3 or not _NAME_RE.match(parts[0]):
            continue
        for i in range(len(parts) - 1, 0, -1):
            if parts[i] in _STATUS_WORDS:
                break
        else:
            continue
        rest = parts[i + 1:]
        ports[normalize_intf(parts[0])] = {
            "desc": " ".join(parts[1:i]),
            "status": parts[i],
            "vlan": rest[0] if len(rest) > 0 else "",
            "duplex": rest[1] if len(rest) > 1 else "",
            "speed": rest[2] if len(rest) > 2 else "",
            "type": " ".join(rest[3:]),
        }
    return ports


def parse_link(output):
    """'show interfaces link' -> {short_name: down_time_text}.

    Header looks like:  Port   Name   Down Time   [Up Time]
    We use the header's column positions so a description can't be mistaken
    for a time, and so the optional Up Time column is ignored.
    """
    result = {}
    down_col = up_col = None
    for line in output.splitlines():
        if "Down Time" in line and line.lstrip().startswith("Port"):
            down_col = line.index("Down Time")
            up_col = line.find("Up Time")
            continue
        parts = line.split()
        if not parts or not _NAME_RE.match(parts[0]):
            continue
        tokens = [(t.start(), t.group()) for t in re.finditer(r"\S+", line)][1:]
        durations = [(pos, tok) for pos, tok in tokens if _DURATION_TOKEN.match(tok)]
        if down_col is not None:
            durations = [(pos, tok) for pos, tok in durations
                         if pos >= down_col - 3 and (up_col is None or up_col < 0 or pos < up_col - 1)]
        if durations:
            result[normalize_intf(parts[0])] = durations[0][1]
    return result


# --------------------------------------------------------------------------
# History file - remembers what earlier runs saw, so reboots don't erase it
# --------------------------------------------------------------------------

def _history_path(host):
    return HISTORY_DIR / (re.sub(r"[^A-Za-z0-9._-]", "_", host) + ".json")


def empty_history(host):
    return {"host": host, "first_run": None, "last_run": None, "runs": 0, "members": {}, "ports": {}}


def load_history(host):
    path = _history_path(host)
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
    return empty_history(host)


def save_history(host, history):
    HISTORY_DIR.mkdir(exist_ok=True)
    path = _history_path(host)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(history, indent=1), encoding="utf-8")
    os.replace(tmp, path)


GAP_TOLERANCE = timedelta(days=3)   # runs at least every 3 days survive a reboot


def _merge_intervals(intervals, slack=GAP_TOLERANCE):
    """Merge overlapping [start, end] datetime pairs.

    A gap shorter than `slack` (e.g. the hours between last night's run and a
    reboot) counts as touching, so running the tool regularly keeps the evidence
    unbroken across reboots.
    """
    merged = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1] + slack:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return merged


def update_coverage(history, member, now, uptime):
    """Record that this member's counters cover [boot, now]; return how far back
    we have unbroken evidence (a datetime), or None if we have none.

    Example: a run 2 months ago saw 1 year of uptime, then the switch rebooted
    1 week ago and nothing ran in between. That 7-week gap is a blind spot, so
    evidence only goes back 1 week.
    """
    entry = history.setdefault("members", {}).setdefault(str(member), {"covered": []})
    intervals = [[datetime.fromisoformat(s), datetime.fromisoformat(e)] for s, e in entry["covered"]]
    if uptime is not None:
        intervals.append([now - uptime, now])
    merged = _merge_intervals(intervals)
    entry["covered"] = [[s.isoformat(timespec="seconds"), e.isoformat(timespec="seconds")] for s, e in merged]
    if merged and merged[-1][1] >= now - timedelta(hours=2):
        return merged[-1][0]
    return None


# --------------------------------------------------------------------------
# Deciding active / inactive / unknown for one port
# --------------------------------------------------------------------------

def evaluate_port(now, window, months, connected, down_text, uptime,
                  last_input, last_output, history_up, covered_since):
    """Return (activity, last_active_datetime_or_None, reason)."""
    evidence = []   # (when the port was last known to be in use, why we think so)

    if connected:
        evidence.append((now, "Link is up now"))

    down, gran = parse_cisco_duration(down_text)
    if down is not None and uptime is not None:
        # A port that never came up since boot shows a down time about equal to
        # the switch's uptime. That is NOT evidence of use, so skip it.
        down_since_boot = down + gran + timedelta(minutes=30) >= uptime
        if not down_since_boot and not connected:
            evidence.append((now - down, f"Link went down {down_text} ago"))

    for text, label in ((last_input, "Last input"), (last_output, "Last output")):
        ago, _ = parse_cisco_duration(text)
        if ago is not None:
            evidence.append((now - ago, f"{label} {text} ago"))

    if history_up:
        evidence.append((history_up, f"Seen up on {history_up:%Y-%m-%d} by an earlier run"))

    last_active, reason = max(evidence, key=lambda e: e[0]) if evidence else (None, "")
    if last_active is not None and now - last_active <= window:
        return "active", last_active, reason

    if covered_since is not None and now - covered_since >= window:
        if last_active is not None:
            return "inactive", last_active, f"Last activity {human_span(now - last_active)} ago"
        return "inactive", None, f"No link or traffic in the last {human_span(now - covered_since)}"

    if covered_since is None:
        return "unknown", last_active, "Switch uptime unknown and no earlier runs - can't judge yet"
    return "unknown", last_active, (
        f"Switch was up only {human_span(now - covered_since)} - can't confirm {months:g} months yet")


# --------------------------------------------------------------------------
# Putting it together
# --------------------------------------------------------------------------

def _port_count(max_port, model=""):
    """How many ports to draw: from the model name if it says (C9300-48P -> 48),
    otherwise round the highest port number seen up to a common size."""
    m = re.search(r"-(8|12|16|24|48)[A-Z]", model or "")
    if m:
        return max(int(m.group(1)), max_port)
    for size in (8, 12, 16, 24, 48):
        if max_port <= size:
            return size
    return LAST_PORT


def build_stack(outputs, host, months=6, history=None, now=None):
    """Turn raw command outputs into the data the HTML page draws.

    Returns (data, history). Pure function - no network, easy to test.
    """
    now = (now or datetime.now()).replace(microsecond=0)
    window = timedelta(days=months * DAYS_PER_MONTH)
    history = history or empty_history(host)
    warnings = []

    version = parse_version(outputs.get("version", ""))
    switch_rows = parse_show_switch(outputs.get("switch", ""))
    neighbors = parse_two_port_table(outputs.get("neighbors", ""))
    stack_ports = parse_two_port_table(outputs.get("stack_ports", ""))
    status = parse_status(outputs.get("status", ""))
    link = parse_link(outputs.get("link", ""))
    intfs = {normalize_intf(i["interface"]): i for i in parse_interfaces(outputs.get("interfaces", ""))}

    if not status and not intfs:
        raise ValueError("No interfaces found. Is this a Cisco IOS / IOS-XE switch?")
    if not outputs.get("link"):
        warnings.append("This switch didn't answer 'show interfaces link', so link down-times "
                        "weren't used. Results rely on Last input/output and earlier runs.")

    # ---- pick the front-panel ports 1-48 for each member ----
    by_member = {}
    for name in set(status) | set(intfs):
        pos = port_position(name)
        if not pos:
            continue
        ptype, member, slot, port = pos
        if slot != 0 or ptype in EXCLUDED_TYPES or not FIRST_PORT <= port <= LAST_PORT:
            continue
        by_member.setdefault(member, {}).setdefault(port, []).append((ptype, name))

    # If two names share a number (2960-X: Gi1/0/1 and uplink Te1/0/1), keep the
    # type that has the most ports on that member - that's the access row.
    chosen = {}
    for member, ports in by_member.items():
        type_count = {}
        for cands in ports.values():
            for ptype, _ in cands:
                type_count[ptype] = type_count.get(ptype, 0) + 1
        chosen[member] = {p: max(cands, key=lambda cand: type_count[cand[0]])[1] for p, cands in ports.items()}

    member_numbers = sorted(set(chosen) | set(switch_rows))
    if not switch_rows:
        warnings.append("'show switch' returned nothing - drawing this as a single switch.")

    # ---- history bookkeeping ----
    if not history.get("first_run"):
        history["first_run"] = now.isoformat(timespec="seconds")
    history["last_run"] = now.isoformat(timespec="seconds")
    history["runs"] = history.get("runs", 0) + 1
    port_history = history.setdefault("ports", {})

    members_out, totals = [], {"active": 0, "inactive": 0, "unknown": 0, "up_now": 0, "total": 0}
    vlan_counts = {}

    for num in member_numbers:
        row = switch_rows.get(num, {})
        vinfo = version["members"].get(num, {})
        uptime = vinfo.get("uptime") or version["uptime"]
        uptime_text = vinfo.get("uptime_text") or version["uptime_text"]
        covered_since = update_coverage(history, num, now, uptime)

        ports_out, counts = [], {"active": 0, "inactive": 0, "unknown": 0, "up_now": 0}
        names = chosen.get(num, {})
        size = _port_count(max(names) if names else LAST_PORT, vinfo.get("model", ""))

        for port in range(1, size + 1):
            name = names.get(port)
            if not name:
                ports_out.append({"num": port, "absent": True})
                continue
            st = status.get(name, {})
            it = intfs.get(name, {})
            state = st.get("status") or ("connected" if it.get("protocol") == "up" else "notconnect")
            connected = state == "connected" or it.get("protocol") == "up"
            hist = port_history.get(name, {})
            hist_up = datetime.fromisoformat(hist["last_seen_up"]) if hist.get("last_seen_up") else None

            activity, last_active, reason = evaluate_port(
                now, window, months, connected, link.get(name), uptime,
                it.get("last_input"), it.get("last_output"), hist_up, covered_since)

            if last_active and (hist_up is None or last_active > hist_up):
                port_history[name] = {"last_seen_up": last_active.isoformat(timespec="seconds")}

            vlan = st.get("vlan") or "?"
            vlan_counts[vlan] = vlan_counts.get(vlan, 0) + 1
            counts[activity] += 1
            counts["up_now"] += int(connected)

            ports_out.append({
                "num": port,
                "name": name,
                "desc": it.get("description") or st.get("desc", ""),
                "status": state,
                "vlan": vlan,
                "speed": st.get("speed", ""),
                "duplex": st.get("duplex", ""),
                "type": st.get("type", ""),
                "activity": activity,
                "last_active": last_active.strftime("%Y-%m-%d") if last_active else "",
                "reason": reason,
                "up_now": connected,
                "admin_down": state == "disabled",
                "err": state.startswith("err-"),
            })

        if counts["unknown"]:
            warnings.append(
                f"Switch {num} has only been up {human_span(uptime) if uptime else 'an unknown time'}, "
                f"so {counts['unknown']} port(s) can't be confirmed inactive yet and are marked Unknown. "
                f"Running this tool regularly fills in the gap.")

        sp = stack_ports.get(num, ("", ""))
        nb = neighbors.get(num, ("", ""))
        members_out.append({
            "number": num,
            "role": row.get("role", "Standalone" if not switch_rows else ""),
            "state": row.get("state", ""),
            "priority": row.get("priority"),
            "mac": row.get("mac", ""),
            "model": vinfo.get("model", ""),
            "uptime": ", ".join(uptime_text.split(", ")[:2]) if uptime_text else "",
            "covered_since": covered_since.strftime("%Y-%m-%d") if covered_since else "",
            "port_count": size,
            "stack_ports": [{"port": i + 1, "status": sp[i], "neighbor": nb[i]} for i in range(2)],
            "counts": counts,
            "ports": ports_out,
        })
        for k in ("active", "inactive", "unknown", "up_now"):
            totals[k] += counts[k]
        totals["total"] += sum(counts[k] for k in ("active", "inactive", "unknown"))

    down_ports = [f"Switch {m} port {i + 1}" for m, pair in sorted(stack_ports.items())
                  for i, st in enumerate(pair) if st.upper() != "OK"]
    if down_ports and len(member_numbers) > 1:
        warnings.insert(0, f"Stack ring is broken: {', '.join(down_ports)} "
                           f"{'is' if len(down_ports) == 1 else 'are'} DOWN. The stack still works as a "
                           f"half ring, but one more cable or switch failure will split it.")

    data = {
        "host": host,
        "hostname": version["hostname"] or outputs.get("prompt", "").rstrip("#>") or host,
        "generated": now.strftime("%Y-%m-%d %H:%M"),
        "months": months,
        "summary": totals,
        "warnings": warnings,
        "vlans": _vlan_legend(vlan_counts),
        "members": members_out,
        "links": _stack_links(neighbors, stack_ports),
        "history_runs": history["runs"],
        "history_since": history["first_run"][:10],
    }
    return data, history


def _vlan_legend(vlan_counts):
    """Most-used VLANs get the 8 palette colors (in a fixed order); the rest share 'other'."""
    special = {"trunk": "trunk", "routed": "routed"}
    numbered = sorted((v for v in vlan_counts if v not in special),
                      key=lambda v: (-vlan_counts[v], int(v) if v.isdigit() else 99999, v))
    legend = []
    for i, v in enumerate(numbered):
        legend.append({"vlan": v, "count": vlan_counts[v], "slot": i + 1 if i < 8 else "other"})
    for v, slot in special.items():
        if v in vlan_counts:
            legend.append({"vlan": v, "count": vlan_counts[v], "slot": slot})
    return legend


def _stack_links(neighbors, stack_ports):
    """Stack cables as a list of {a, pa, b, pb, ok}, each cable listed once."""
    links, seen = [], set()
    for a, (n1, n2) in neighbors.items():
        for pa, nb in ((1, n1), (2, n2)):
            if not nb.isdigit():
                continue
            b = int(nb)
            back = neighbors.get(b, ("", ""))
            # which of b's ports points back at a? (prefer the opposite port number)
            pb_opts = [i + 1 for i in range(2) if back[i] == str(a)]
            pb = (3 - pa) if (3 - pa) in pb_opts else (pb_opts[0] if pb_opts else 0)
            key = tuple(sorted([(a, pa), (b, pb)]))
            if key in seen:
                continue
            seen.add(key)
            ok = all(stack_ports.get(m, ("OK", "OK"))[p - 1].upper() == "OK"
                     for m, p in ((a, pa), (b, pb)) if p)
            links.append({"a": a, "pa": pa, "b": b, "pb": pb, "ok": ok})
    return links


# --------------------------------------------------------------------------
# Talking to the switch
# --------------------------------------------------------------------------

def collect_outputs(host, username, password, secret, protocol, progress=print):
    """Log in once and run every command in COMMANDS. Unsupported commands -> ''."""
    from netmiko import ConnectHandler  # imported here so --demo works without a switch

    device = {
        "device_type": "cisco_ios_telnet" if protocol == "telnet" else "cisco_ios",
        "host": host,
        "username": username,
        "password": password,
        "secret": secret,
    }
    outputs = {}
    with ConnectHandler(**device) as conn:
        if secret:
            conn.enable()
        outputs["prompt"] = conn.find_prompt()
        for key, command in COMMANDS.items():
            progress(f"  {command}")
            try:
                text = conn.send_command(command, read_timeout=180)
            except Exception as exc:  # one bad command shouldn't stop the rest
                progress(f"    skipped ({exc})")
                text = ""
            outputs[key] = "" if INVALID_RE.search(text or "") else (text or "")
    return outputs


def render_html(data):
    env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)), autoescape=select_autoescape(["html"]))
    # Escape <, >, & so text from switch descriptions can't break out of the <script> tag.
    data_json = (json.dumps(data).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026"))
    return env.get_template("topology.html").render(data=data, data_json=data_json)


def write_output(data, html):
    OUTPUT_DIR.mkdir(exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", data["hostname"] or data["host"])
    path = OUTPUT_DIR / f"{safe}_topology_{datetime.now():%Y%m%d_%H%M}.html"
    path.write_text(html, encoding="utf-8")
    return path


def run_topology(host, username, password, secret, protocol="telnet", months=6, progress=print):
    """Collect -> decide -> remember -> render. Returns (data, html, saved_path)."""
    outputs = collect_outputs(host, username, password, secret, protocol, progress)
    history = load_history(host)
    data, history = build_stack(outputs, host, months, history)
    save_history(host, history)
    html = render_html(data)
    path = write_output(data, html)
    return data, html, path


def run_demo(months=6, save=True):
    """Made-up 3-member stack so you can see the page without a switch."""
    from demo_outputs import demo_outputs
    data, _ = build_stack(demo_outputs(), "demo-stack", months, history=None)
    html = render_html(data)
    path = write_output(data, html) if save else None
    return data, html, path


def main():
    parser = argparse.ArgumentParser(description="Draw a Cisco switch stack: ports 1-48, VLANs, and activity.")
    parser.add_argument("hosts", nargs="*", help="Stack IP(s) or hostname(s)")
    parser.add_argument("-u", "--username", help="Username for authentication")
    parser.add_argument("-p", "--protocol", choices=["telnet", "ssh"], default="telnet",
                        help="Connection protocol (default: telnet)")
    parser.add_argument("-m", "--months", type=float, default=6, help="Activity window in months (default: 6)")
    parser.add_argument("--demo", action="store_true", help="Build a page from made-up sample data")
    parser.add_argument("--no-open", action="store_true", help="Don't open the page in a browser")
    args = parser.parse_args()

    if args.demo:
        _, _, path = run_demo(args.months)
        print(f"Demo page saved to {path}")
        if not args.no_open:
            webbrowser.open(path.as_uri())
        return

    if not args.hosts or not args.username:
        parser.error("give at least one host and -u USERNAME (or use --demo)")

    # CPA_PASSWORD / CPA_SECRET let a scheduled task run without prompting.
    password = os.environ.get("CPA_PASSWORD") or getpass.getpass("Password: ")
    secret = os.environ.get("CPA_SECRET")
    if secret is None:
        secret = getpass.getpass("Enable Secret (press enter if not needed): ")

    failed = 0
    for host in args.hosts:
        print(f"Connecting to {host} via {args.protocol}...")
        try:
            data, _, path = run_topology(host, args.username, password, secret, args.protocol, args.months)
        except Exception as exc:
            print(f"  Error: {exc}")
            failed += 1
            continue
        s = data["summary"]
        print(f"  {len(data['members'])} member(s): {s['active']} active, {s['inactive']} inactive, "
              f"{s['unknown']} unknown")
        print(f"  Saved to {path}")
        if not args.no_open:
            webbrowser.open(path.as_uri())
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
